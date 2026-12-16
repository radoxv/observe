// Explicit caller-owned per-worker sharded counters and histograms for observe.meters.
// Zero global singletons or hidden TLS: each worker creates and destroys its own
// WorkerMeterShard from a MeterRegistry. Strict lock order: MeterRegistryState.mtx -> WorkerShardState.mtx.
module meters

import base.errors
import math
import sync
import sync.stdatomic

const shard_counter_lease_chunk = u64(1) << 52
const shard_hist_count_lease_chunk = u64(1) << 52
const hist_sum_safe_bound = 1.0e307
const hist_sum_grant_bound = 9.999e306
const hist_sum_lease_chunk = 1.0e295

struct ShardSlot {
mut:
	metric_idx         int
	series_idx         int
	kind               InstrumentKind
	counter_delta      u64
	counter_credit     u64
	hist_count         u64
	hist_count_credit  u64
	hist_sum           f64
	hist_sum_mag_limit f64
	hist_min           f64
	hist_max           f64
	hist_buckets       []u64
	pending_hh_obs     u64
}

// ShardKeyEntry is strictly worker-private (never accessed by registry threads).
struct ShardKeyEntry {
mut:
	metric_idx int
	key_hash   u64
	labels     []LabelEntry
	slot_idx   int
}

struct WorkerShardState {
mut:
	mtx                  &sync.Mutex = unsafe { nil }
	closed               bool
	alive                bool
	reg                  &MeterRegistryState = unsafe { nil }
	st_addr              u64
	birth_ns             u64
	cfg                  RegistryConfig
	track_hh_all         bool
	prev                 &WorkerShardState = unsafe { nil }
	next                 &WorkerShardState = unsafe { nil }
	pending_observations u64
	slots                []ShardSlot
	// Worker-private lookup & scratch state (only accessed by owning worker until destroy).
	metric_kinds   []InstrumentKind
	metric_bounds  [][]f64
	unlabeled_slot []int
	scratch_labels []Label
	key_entries    []ShardKeyEntry
	ht             []int
	ht_mask        int
}

// WorkerMeterShard is a single-owner, caller-owned per-worker shard bound to a
// MeterRegistry. Each worker thread creates its own shard via reg.new_worker_shard()
// to accumulate counter additions and histogram observations for admitted normal
// series without contending on the global registry mutex. Call destroy() idempotently
// after worker quiescence.
pub struct WorkerMeterShard {
mut:
	state &WorkerShardState = unsafe { nil }
}

fn shard_metric_key_hash(metric_idx int, label_hash u64) u64 {
	mut h := label_hash ^ (u64(metric_idx + 1) * u64(0x9e3779b97f4a7c15))
	h ^= h >> 30
	h *= u64(0xbf58476d1ce4e5b9)
	h ^= h >> 27
	return h
}

fn grant_counter_lease(mut sr SeriesData) u64 {
	avail := sr.counter_credit_avail
	if avail < 2 {
		return 0
	}
	half := avail >> 1
	lease := if half > shard_counter_lease_chunk { shard_counter_lease_chunk } else { half }
	sr.counter_credit_avail -= lease
	return lease
}

fn grant_hist_count_lease(mut sr SeriesData) u64 {
	avail := sr.hist_count_credit_avail
	if avail < 2 {
		return 0
	}
	half := avail >> 1
	lease := if half > shard_hist_count_lease_chunk { shard_hist_count_lease_chunk } else { half }
	sr.hist_count_credit_avail -= lease
	return lease
}

fn grant_hist_sum_lease(mut sr SeriesData) f64 {
	used := math.abs(sr.hist_sum) + sr.hist_sum_leased_mag
	if used >= hist_sum_grant_bound {
		return 0.0
	}
	avail := hist_sum_grant_bound - used
	half := avail * 0.5
	if half <= 0.0 || math.is_nan(half) || math.is_inf(half, 0) {
		return 0.0
	}
	lease := if half > hist_sum_lease_chunk { hist_sum_lease_chunk } else { half }
	raw_leased := sr.hist_sum_leased_mag + lease
	next_leased := if sr.hist_sum_leased_mag > 0.0 {
		math.nextafter(raw_leased, math.inf(1))
	} else {
		lease
	}
	if next_leased <= sr.hist_sum_leased_mag || math.is_nan(next_leased)
		|| math.is_inf(next_leased, 0)
		|| math.abs(sr.hist_sum) + next_leased > hist_sum_safe_bound {
		return 0.0
	}
	sr.hist_sum_leased_mag = next_leased
	sr.hist_sum_leased_shards++
	return lease
}

fn merge_hist_slot_into_series(mut dst SeriesData, slot &ShardSlot) {
	if slot.hist_count == 0 {
		return
	}
	if dst.hist_count == 0 {
		dst.hist_min = slot.hist_min
		dst.hist_max = slot.hist_max
	} else {
		if slot.hist_min < dst.hist_min {
			dst.hist_min = slot.hist_min
		}
		if slot.hist_max > dst.hist_max {
			dst.hist_max = slot.hist_max
		}
	}
	dst.hist_count += slot.hist_count
	dst.hist_sum += slot.hist_sum
	for bi := 0; bi < slot.hist_buckets.len && bi < dst.hist_buckets.len; bi++ {
		dst.hist_buckets[bi] += slot.hist_buckets[bi]
	}
}

fn merge_hist_slot_into_merged(mut dst MergedSeries, slot &ShardSlot) {
	if slot.hist_count == 0 {
		return
	}
	if dst.hist_count == 0 {
		dst.hist_min = slot.hist_min
		dst.hist_max = slot.hist_max
	} else {
		if slot.hist_min < dst.hist_min {
			dst.hist_min = slot.hist_min
		}
		if slot.hist_max > dst.hist_max {
			dst.hist_max = slot.hist_max
		}
	}
	dst.hist_count += slot.hist_count
	dst.hist_sum += slot.hist_sum
	for bi := 0; bi < slot.hist_buckets.len && bi < dst.hist_buckets.len; bi++ {
		dst.hist_buckets[bi] += slot.hist_buckets[bi]
	}
}

fn reset_hist_slot_deltas(mut slot ShardSlot) {
	slot.hist_count = 0
	slot.hist_sum = 0.0
	slot.hist_min = 0.0
	slot.hist_max = 0.0
	for bi := 0; bi < slot.hist_buckets.len; bi++ {
		slot.hist_buckets[bi] = 0
	}
}

// lock_all_shards_locked acquires every active shard mutex in immutable list order
// (st.mtx -> shard_1.mtx -> ... -> shard_k.mtx) to establish a single atomic
// linearization point for snapshot(), stats(), close(), heavy_hitters_snapshot(),
// and aggregate overflow preflight. Caller MUST hold st.mtx and NO shard mutex.
fn lock_all_shards_locked(st &MeterRegistryState) {
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		cur.mtx.lock()
		cur = cur.next
	}
}

// unlock_all_shards_locked releases every active shard mutex previously acquired
// by lock_all_shards_locked while still holding st.mtx.
fn unlock_all_shards_locked(st &MeterRegistryState) {
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		cur.mtx.unlock()
		cur = cur.next
	}
}

fn release_hist_mag_lease_amount(mut sr SeriesData, amount f64) {
	if amount <= 0.0 {
		return
	}
	if sr.hist_sum_leased_shards > 0 {
		sr.hist_sum_leased_shards--
	}
	if sr.hist_sum_leased_shards == 0 {
		sr.hist_sum_leased_mag = 0.0
	} else if sr.hist_sum_leased_mag > amount {
		rem := sr.hist_sum_leased_mag - amount
		sr.hist_sum_leased_mag = math.nextafter(rem, math.inf(1))
	} else {
		sr.hist_sum_leased_mag = 0.0
	}
}

fn return_hist_mag_lease(mut sr SeriesData, mut slot ShardSlot) {
	if slot.hist_sum_mag_limit > 0.0 {
		release_hist_mag_lease_amount(mut sr, slot.hist_sum_mag_limit)
		slot.hist_sum_mag_limit = 0.0
	}
}

// flush_shard_locked drains all pending deltas from s into st. Always revokes
// each histogram slot's magnitude lease prior to merging slot.hist_sum (preserving
// |sr.hist_sum| + sr.hist_sum_leased_mag <= hist_sum_safe_bound across repeated
// flushes) and re-grants a fresh lease against updated headroom when !return_leases.
// Caller MUST hold BOTH st.mtx and s.mtx.
fn flush_shard_locked(mut st MeterRegistryState, mut s WorkerShardState, return_leases bool) {
	for i := 0; i < s.slots.len; i++ {
		mut slot := &s.slots[i]
		mut m := &st.metrics[slot.metric_idx]
		mut sr := &m.series[slot.series_idx]
		if slot.kind == .counter {
			if slot.counter_delta > 0 {
				sr.counter_val += slot.counter_delta
				slot.counter_delta = 0
			}
			if return_leases && slot.counter_credit > 0 {
				sr.counter_credit_avail += slot.counter_credit
				slot.counter_credit = 0
			}
		} else if slot.kind == .histogram {
			// Always revoke magnitude lease before merging slot.hist_sum so
			// repeated observe+flush cycles can never spend a lease multiple times.
			return_hist_mag_lease(mut sr, mut slot)
			if slot.hist_count > 0 {
				merge_hist_slot_into_series(mut sr, slot)
				reset_hist_slot_deltas(mut slot)
			}
			if return_leases {
				if slot.hist_count_credit > 0 {
					sr.hist_count_credit_avail += slot.hist_count_credit
					slot.hist_count_credit = 0
				}
			} else {
				slot.hist_sum_mag_limit = grant_hist_sum_lease(mut sr)
			}
		}
		if slot.pending_hh_obs > 0 {
			if st.cfg.enable_heavy_hitters && st.cfg.heavy_hitters.scope == .all_accepted {
				hh_observe_entries_weighted(mut m.hh, st.cfg.heavy_hitters, sr.labels,
					sr.label_hash, slot.pending_hh_obs)
			}
			slot.pending_hh_obs = 0
		}
	}
	if s.pending_observations > 0 {
		st.total_observations += s.pending_observations
		s.pending_observations = 0
	}
}

// peek_series_counter_total_all_locked computes the exact aggregate u64 counter
// value across st and all active shards without mutating any state.
// Caller MUST hold st.mtx AND all shard mutexes (via lock_all_shards_locked).
fn peek_series_counter_total_all_locked(st &MeterRegistryState, metric_idx int, series_idx int) u64 {
	mut total := st.metrics[metric_idx].series[series_idx].counter_val
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		for i := 0; i < cur.slots.len; i++ {
			if cur.slots[i].metric_idx == metric_idx && cur.slots[i].series_idx == series_idx
				&& cur.slots[i].kind == .counter {
				total += cur.slots[i].counter_delta
			}
		}
		cur = cur.next
	}
	return total
}

// reclaim_counter_credits_needed_all_locked reclaims unused counter leases for
// (metric_idx, series_idx) until sr.counter_credit_avail >= needed.
// Caller MUST hold st.mtx AND all shard mutexes (via lock_all_shards_locked).
fn reclaim_counter_credits_needed_all_locked(mut st MeterRegistryState, metric_idx int, series_idx int, needed u64) {
	mut sr := &st.metrics[metric_idx].series[series_idx]
	mut cur := st.shards_head
	for cur != unsafe { nil } && sr.counter_credit_avail < needed {
		for i := 0; i < cur.slots.len; i++ {
			if cur.slots[i].metric_idx == metric_idx && cur.slots[i].series_idx == series_idx
				&& cur.slots[i].kind == .counter && cur.slots[i].counter_credit > 0 {
				sr.counter_credit_avail += cur.slots[i].counter_credit
				cur.slots[i].counter_credit = 0
				if sr.counter_credit_avail >= needed {
					break
				}
			}
		}
		cur = cur.next
	}
}

// peek_series_hist_total_all_locked computes the exact aggregate histogram count
// and merged f64 sum across st and all active shards without mutating any state.
// Caller MUST hold st.mtx AND all shard mutexes (via lock_all_shards_locked).
fn peek_series_hist_total_all_locked(st &MeterRegistryState, metric_idx int, series_idx int) (u64, f64) {
	sr := st.metrics[metric_idx].series[series_idx]
	mut total_cnt := sr.hist_count
	mut total_sum := sr.hist_sum
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		for i := 0; i < cur.slots.len; i++ {
			if cur.slots[i].metric_idx == metric_idx && cur.slots[i].series_idx == series_idx
				&& cur.slots[i].kind == .histogram && cur.slots[i].hist_count > 0 {
				total_cnt += cur.slots[i].hist_count
				total_sum += cur.slots[i].hist_sum
			}
		}
		cur = cur.next
	}
	return total_cnt, total_sum
}

// flush_series_hist_all_locked flushes and reclaims all shard histogram deltas
// and leases for (metric_idx, series_idx) after preflight acceptance.
// Caller MUST hold st.mtx AND all shard mutexes (via lock_all_shards_locked).
fn flush_series_hist_all_locked(mut st MeterRegistryState, metric_idx int, series_idx int) {
	mut m := &st.metrics[metric_idx]
	mut sr := &m.series[series_idx]
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		for i := 0; i < cur.slots.len; i++ {
			if cur.slots[i].metric_idx == metric_idx && cur.slots[i].series_idx == series_idx
				&& cur.slots[i].kind == .histogram {
				mut slot := &cur.slots[i]
				if slot.hist_count > 0 {
					merge_hist_slot_into_series(mut sr, slot)
					reset_hist_slot_deltas(mut slot)
				}
				if slot.hist_count_credit > 0 {
					sr.hist_count_credit_avail += slot.hist_count_credit
					slot.hist_count_credit = 0
				}
				slot.hist_sum_mag_limit = 0.0
				if slot.pending_hh_obs > 0 {
					if st.cfg.enable_heavy_hitters && st.cfg.heavy_hitters.scope == .all_accepted {
						hh_observe_entries_weighted(mut m.hh, st.cfg.heavy_hitters, sr.labels,
							sr.label_hash, slot.pending_hh_obs)
					}
					slot.pending_hh_obs = 0
				}
			}
		}
		cur = cur.next
	}
	sr.hist_sum_leased_mag = 0.0
	sr.hist_sum_leased_shards = 0
}

// merge_active_shards_into_snapshot_locked atomically freezes all shards via 2PL
// (st.mtx -> shard_1.mtx -> ... -> shard_k.mtx), folds un-flushed shard deltas into
// merged working copies at one single linearization point, and releases all shard mutexes.
fn merge_active_shards_into_snapshot_locked(st &MeterRegistryState, metric_offsets []int, mut merged []MergedSeries) {
	lock_all_shards_locked(st)
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		for i := 0; i < cur.slots.len; i++ {
			slot := &cur.slots[i]
			flat_idx := metric_offsets[slot.metric_idx] + slot.series_idx
			if slot.kind == .counter {
				if slot.counter_delta > 0 {
					merged[flat_idx].counter_val += slot.counter_delta
				}
			} else if slot.kind == .histogram && slot.hist_count > 0 {
				merge_hist_slot_into_merged(mut merged[flat_idx], slot)
			}
		}
		cur = cur.next
	}
	unlock_all_shards_locked(st)
}

fn sum_active_shard_observations_locked(st &MeterRegistryState) u64 {
	lock_all_shards_locked(st)
	mut total := u64(0)
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		total += cur.pending_observations
		cur = cur.next
	}
	unlock_all_shards_locked(st)
	return total
}

fn flush_shards_heavy_hitters_locked(mut st MeterRegistryState) {
	lock_all_shards_locked(st)
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		for i := 0; i < cur.slots.len; i++ {
			if cur.slots[i].pending_hh_obs > 0 {
				mi := cur.slots[i].metric_idx
				si := cur.slots[i].series_idx
				mut m := &st.metrics[mi]
				sr := m.series[si]
				hh_observe_entries_weighted(mut m.hh, st.cfg.heavy_hitters, sr.labels,
					sr.label_hash, cur.slots[i].pending_hh_obs)
				cur.slots[i].pending_hh_obs = 0
			}
		}
		cur = cur.next
	}
	unlock_all_shards_locked(st)
}

fn close_and_flush_all_shards_locked(mut st MeterRegistryState) {
	lock_all_shards_locked(st)
	// Publish single registry-level close point AFTER freezing every shard mutex
	// so both mutations and pre-validation error precedence (40203 vs 40212/40207)
	// linearize globally across all shards at one atomic instant.
	stdatomic.store_i64(&st.closed_flag, 1)
	mut cur := st.shards_head
	for cur != unsafe { nil } {
		cur.closed = true
		flush_shard_locked(mut st, mut cur, true)
		cur = cur.next
	}
	unlock_all_shards_locked(st)
}

fn shard_ht_lookup_private(s &WorkerShardState, metric_idx int, sorted []Label, n int, mh u64) int {
	if s.ht.len == 0 {
		return -1
	}
	mask := s.ht_mask
	mut pos := int(mh & u64(mask))
	for s.ht[pos] != -1 {
		kidx := s.ht[pos]
		ke := s.key_entries[kidx]
		if ke.metric_idx == metric_idx && ke.key_hash == mh && labels_match_n(ke.labels, sorted, n) {
			return ke.slot_idx
		}
		pos = (pos + 1) & mask
	}
	return -1
}

fn shard_ht_insert_raw(mut ht []int, mask int, mh u64, kidx int) {
	mut pos := int(mh & u64(mask))
	for ht[pos] != -1 {
		pos = (pos + 1) & mask
	}
	ht[pos] = kidx
}

// shard_append_slot_locked appends slot to s.slots using explicit doubling (zero
// uncapped << realloc leaks under -gc none). Caller MUST hold BOTH st.mtx and s.mtx.
fn shard_append_slot_locked(mut s WorkerShardState, slot ShardSlot) int {
	if s.slots.len == s.slots.cap {
		mut new_cap := if s.slots.cap == 0 {
			if s.cfg.max_total_series < 16 {
				s.cfg.max_total_series
			} else {
				16
			}
		} else {
			if s.slots.cap > s.cfg.max_total_series / 2 {
				s.cfg.max_total_series
			} else {
				s.slots.cap * 2
			}
		}
		if new_cap <= s.slots.len {
			new_cap = s.slots.len + 1
		}
		mut next_slots := []ShardSlot{cap: new_cap}
		for i := 0; i < s.slots.len; i++ {
			next_slots << s.slots[i]
		}
		if s.slots.cap > 0 {
			unsafe { (&array(&s.slots)).free() }
		}
		s.slots = next_slots
	}
	idx := s.slots.len
	s.slots << slot
	return idx
}

fn shard_install_key_private(mut s WorkerShardState, metric_idx int, sorted []Label, n int, mh u64, slot_idx int) {
	if s.key_entries.len == s.key_entries.cap {
		mut new_cap := if s.key_entries.cap == 0 {
			if s.cfg.max_total_series < 16 {
				s.cfg.max_total_series
			} else {
				16
			}
		} else {
			if s.key_entries.cap > s.cfg.max_total_series / 2 {
				s.cfg.max_total_series
			} else {
				s.key_entries.cap * 2
			}
		}
		if new_cap <= s.key_entries.len {
			new_cap = s.key_entries.len + 1
		}
		mut next_keys := []ShardKeyEntry{cap: new_cap}
		for i := 0; i < s.key_entries.len; i++ {
			next_keys << s.key_entries[i]
		}
		if s.key_entries.cap > 0 {
			unsafe { (&array(&s.key_entries)).free() }
		}
		s.key_entries = next_keys
	}
	kidx := s.key_entries.len
	s.key_entries << ShardKeyEntry{
		metric_idx: metric_idx
		key_hash:   mh
		labels:     clone_label_entries_n(sorted, n)
		slot_idx:   slot_idx
	}
	if s.ht.len == 0 {
		init_cap := 32
		s.ht = []int{len: init_cap, init: -1}
		s.ht_mask = init_cap - 1
		shard_ht_insert_raw(mut s.ht, s.ht_mask, mh, kidx)
		return
	}
	if s.ht.len <= max_int / 2 && s.key_entries.len > s.ht.len / 2 {
		new_cap := s.ht.len * 2
		mut new_ht := []int{len: new_cap, init: -1}
		new_mask := new_cap - 1
		for i := 0; i < s.key_entries.len; i++ {
			shard_ht_insert_raw(mut new_ht, new_mask, s.key_entries[i].key_hash, i)
		}
		unsafe { s.ht.free() }
		s.ht = new_ht
		s.ht_mask = new_mask
		return
	}
	shard_ht_insert_raw(mut s.ht, s.ht_mask, mh, kidx)
}

fn shard_cache_metric_meta_locked(mut s WorkerShardState, m &MetricDef, metric_idx int) {
	if s.metric_kinds[metric_idx] != .unset {
		return
	}
	s.metric_kinds[metric_idx] = m.kind
	if m.kind == .histogram && m.bounds.len > 0 {
		mut b := []f64{cap: m.bounds.len}
		for i := 0; i < m.bounds.len; i++ {
			b << m.bounds[i]
		}
		s.metric_bounds[metric_idx] = b
	}
}

fn free_shard_state(mut s WorkerShardState) {
	for i := 0; i < s.slots.len; i++ {
		if s.slots[i].hist_buckets.cap > 0 {
			unsafe { s.slots[i].hist_buckets.free() }
		}
	}
	if s.slots.cap > 0 {
		unsafe { s.slots.free() }
	}
	for i := 0; i < s.key_entries.len; i++ {
		free_label_entries(mut s.key_entries[i].labels)
	}
	if s.key_entries.cap > 0 {
		unsafe { s.key_entries.free() }
	}
	if s.ht.cap > 0 {
		unsafe { s.ht.free() }
	}
	if s.metric_kinds.cap > 0 {
		unsafe { s.metric_kinds.free() }
	}
	for i := 0; i < s.metric_bounds.len; i++ {
		if s.metric_bounds[i].cap > 0 {
			unsafe { s.metric_bounds[i].free() }
		}
	}
	if s.metric_bounds.cap > 0 {
		unsafe { (&array(&s.metric_bounds)).free() }
	}
	if s.unlabeled_slot.cap > 0 {
		unsafe { s.unlabeled_slot.free() }
	}
	if s.scratch_labels.cap > 0 {
		unsafe { s.scratch_labels.free() }
	}
	if s.mtx != unsafe { nil } {
		s.mtx.destroy()
		unsafe { free(s.mtx) }
		s.mtx = unsafe { nil }
	}
	unsafe { free(s) }
}

// new_worker_shard creates an explicit caller-owned per-worker shard bound to r.
// Fails with err_uninitialized if r is uninitialized/destroyed or err_closed if r is closed.
pub fn (r MeterRegistry) new_worker_shard() !WorkerMeterShard {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	cfg := st.cfg
	scratch := if cfg.max_labels_per_series > 0 {
		[]Label{len: cfg.max_labels_per_series}
	} else {
		[]Label{}
	}
	mut s := &WorkerShardState{
		mtx:                  sync.new_mutex()
		closed:               false
		alive:                true
		reg:                  st
		st_addr:              u64(voidptr(st))
		birth_ns:             st.birth_ns
		cfg:                  cfg
		track_hh_all:         cfg.enable_heavy_hitters && cfg.heavy_hitters.scope == .all_accepted
		prev:                 unsafe { nil }
		next:                 st.shards_head
		pending_observations: 0
		metric_kinds:         []InstrumentKind{len: cfg.max_metrics, init: .unset}
		metric_bounds:        [][]f64{len: cfg.max_metrics}
		unlabeled_slot:       []int{len: cfg.max_metrics, init: -1}
		scratch_labels:       scratch
		ht_mask:              0
	}
	if st.shards_head != unsafe { nil } {
		st.shards_head.prev = s
	}
	st.shards_head = s
	stdatomic.add_i64(&st.ref_count, 1)
	st.mtx.unlock()
	return WorkerMeterShard{
		state: s
	}
}

// is_valid reports whether s is initialized and not yet destroyed.
pub fn (s WorkerMeterShard) is_valid() bool {
	return s.state != unsafe { nil } && s.state.alive
}

fn shard_counter_cold_path(mut s WorkerShardState, h CounterHandle, delta u64, labels []Label) ! {
	mut st := s.reg
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_handle_locked(st, h.state_addr, h.birth_ns, h.metric_idx, h.valid, .counter)!
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	n := validate_and_sort_labels_into(labels, st.cfg, false, mut s.scratch_labels)!
	lh := hash_sorted_labels_n(s.scratch_labels, n, s.birth_ns)
	sidx, is_ov := counter_add_locked(mut st, h.metric_idx, delta, s.scratch_labels, n, lh)!
	shard_cache_metric_meta_locked(mut s, &st.metrics[h.metric_idx], h.metric_idx)
	if !is_ov {
		mut sr := &st.metrics[h.metric_idx].series[sidx]
		lease := grant_counter_lease(mut sr)
		s.mtx.lock()
		if !s.closed {
			slot_idx := shard_append_slot_locked(mut s, ShardSlot{
				metric_idx:     h.metric_idx
				series_idx:     sidx
				kind:           .counter
				counter_delta:  0
				counter_credit: lease
			})
			if n == 0 {
				s.unlabeled_slot[h.metric_idx] = slot_idx
			} else {
				mh := shard_metric_key_hash(h.metric_idx, lh)
				shard_install_key_private(mut s, h.metric_idx, s.scratch_labels, n, mh,
					slot_idx)
			}
		} else if lease > 0 {
			sr.counter_credit_avail += lease
		}
		s.mtx.unlock()
	}
}

fn shard_counter_credit_slow_path(mut s WorkerShardState, metric_idx int, slot_idx int, delta u64) ! {
	mut st := s.reg
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	lock_all_shards_locked(st)
	defer {
		unlock_all_shards_locked(st)
	}
	series_idx := s.slots[slot_idx].series_idx
	// Non-mutating preflight: reject before touching any credit, delta, or heavy hitter.
	exact_total := peek_series_counter_total_all_locked(st, metric_idx, series_idx)
	if exact_total > max_u64_val - delta {
		return errors.new_literal(err_overflow, .limit_exceeded, 'counter u64 overflow')
	}
	mut m := &st.metrics[metric_idx]
	mut sr := &m.series[series_idx]
	// Accepted: pull caller's own credit first, then reclaim from other shards only if needed.
	if s.slots[slot_idx].counter_credit > 0 {
		sr.counter_credit_avail += s.slots[slot_idx].counter_credit
		s.slots[slot_idx].counter_credit = 0
	}
	if delta > sr.counter_credit_avail {
		reclaim_counter_credits_needed_all_locked(mut st, metric_idx, series_idx, delta)
	}
	sr.counter_val += delta
	sr.counter_credit_avail -= delta
	st.total_observations++
	if st.cfg.enable_heavy_hitters && st.cfg.heavy_hitters.scope == .all_accepted {
		hh_observe_entries_weighted(mut m.hh, st.cfg.heavy_hitters, sr.labels, sr.label_hash,
			1)
	}
	lease := grant_counter_lease(mut sr)
	if lease > 0 {
		s.slots[slot_idx].counter_credit = lease
	}
}

// counter_add adds delta to the counter series identified by (h, labels) via this worker shard.
// Cached admitted normal series accumulate locally without contending on the global registry mutex.
pub fn (s WorkerMeterShard) counter_add(h CounterHandle, delta u64, labels []Label) ! {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized worker meter shard')
	}
	mut st_s := unsafe { &WorkerShardState(s.state) }
	if !h.valid || h.state_addr == 0 || h.state_addr != st_s.st_addr || h.birth_ns != st_s.birth_ns
		|| h.metric_idx < 0 || h.metric_idx >= st_s.cfg.max_metrics {
		return errors.new_literal(err_invalid_handle, .invalid_input, 'invalid or cross-registry handle')
	}
	cached_kind := st_s.metric_kinds[h.metric_idx]
	if cached_kind == .unset {
		shard_counter_cold_path(mut st_s, h, delta, labels)!
		return
	}
	if cached_kind != .counter {
		return errors.new_literal(err_invalid_handle, .invalid_input, 'handle kind mismatch')
	}
	if stdatomic.load_i64(&st_s.reg.closed_flag) != 0 {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	mut slot_idx := -1
	if labels.len == 0 {
		slot_idx = st_s.unlabeled_slot[h.metric_idx]
	} else {
		n := validate_and_sort_labels_into(labels, st_s.cfg, false, mut st_s.scratch_labels)!
		lh := hash_sorted_labels_n(st_s.scratch_labels, n, st_s.birth_ns)
		mh := shard_metric_key_hash(h.metric_idx, lh)
		slot_idx = shard_ht_lookup_private(st_s, h.metric_idx, st_s.scratch_labels, n, mh)
	}
	if slot_idx < 0 {
		shard_counter_cold_path(mut st_s, h, delta, labels)!
		return
	}
	st_s.mtx.lock()
	if st_s.closed {
		st_s.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if delta <= st_s.slots[slot_idx].counter_credit {
		st_s.slots[slot_idx].counter_delta += delta
		st_s.slots[slot_idx].counter_credit -= delta
		if st_s.track_hh_all {
			st_s.slots[slot_idx].pending_hh_obs++
		}
		st_s.pending_observations++
		st_s.mtx.unlock()
		return
	}
	st_s.mtx.unlock()
	shard_counter_credit_slow_path(mut st_s, h.metric_idx, slot_idx, delta)!
}

// counter_inc increments the counter series identified by (h, labels) by 1 via this worker shard.
pub fn (s WorkerMeterShard) counter_inc(h CounterHandle, labels []Label) ! {
	return s.counter_add(h, 1, labels)
}

fn shard_histogram_cold_path(mut s WorkerShardState, h HistogramHandle, value f64, labels []Label) ! {
	mut st := s.reg
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_handle_locked(st, h.state_addr, h.birth_ns, h.metric_idx, h.valid, .histogram)!
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if math.is_nan(value) || math.is_inf(value, 0) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'histogram observation must be finite')
	}
	n := validate_and_sort_labels_into(labels, st.cfg, true, mut s.scratch_labels)!
	lh := hash_sorted_labels_n(s.scratch_labels, n, s.birth_ns)
	sidx, is_ov := histogram_observe_locked(mut st, h.metric_idx, value, s.scratch_labels, n,
		lh)!
	shard_cache_metric_meta_locked(mut s, &st.metrics[h.metric_idx], h.metric_idx)
	if !is_ov {
		mut m := &st.metrics[h.metric_idx]
		mut sr := &m.series[sidx]
		cnt_lease := grant_hist_count_lease(mut sr)
		mag_lease := grant_hist_sum_lease(mut sr)
		s.mtx.lock()
		if !s.closed {
			buckets := []u64{len: m.bounds.len + 1, init: 0}
			slot_idx := shard_append_slot_locked(mut s, ShardSlot{
				metric_idx:         h.metric_idx
				series_idx:         sidx
				kind:               .histogram
				hist_count:         0
				hist_count_credit:  cnt_lease
				hist_sum:           0.0
				hist_sum_mag_limit: mag_lease
				hist_min:           0.0
				hist_max:           0.0
				hist_buckets:       buckets
			})
			if n == 0 {
				s.unlabeled_slot[h.metric_idx] = slot_idx
			} else {
				mh := shard_metric_key_hash(h.metric_idx, lh)
				shard_install_key_private(mut s, h.metric_idx, s.scratch_labels, n, mh,
					slot_idx)
			}
		} else {
			if cnt_lease > 0 {
				sr.hist_count_credit_avail += cnt_lease
			}
			if mag_lease > 0.0 {
				release_hist_mag_lease_amount(mut sr, mag_lease)
			}
		}
		s.mtx.unlock()
	}
}

fn shard_histogram_slow_path(mut s WorkerShardState, metric_idx int, slot_idx int, value f64, bin int) ! {
	mut st := s.reg
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	lock_all_shards_locked(st)
	defer {
		unlock_all_shards_locked(st)
	}
	series_idx := s.slots[slot_idx].series_idx
	// Strictly non-mutating preflight: check exact aggregate count & sum BEFORE
	// modifying any registry series, shard delta, lease, or heavy-hitter bucket.
	total_cnt, total_sum := peek_series_hist_total_all_locked(st, metric_idx, series_idx)
	if total_cnt == max_u64_val {
		return errors.new_literal(err_overflow, .limit_exceeded, 'histogram count overflow')
	}
	exact_next := total_sum + value
	if math.is_nan(exact_next) || math.is_inf(exact_next, 0) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'histogram sum overflowed to non-finite')
	}

	// Accepted: decide BEFORE mutating caller's slot whether full series consolidation
	// is required, so flush_series_hist_all_locked always uses the exact same shard
	// summation order as peek_series_hist_total_all_locked (bit-exact commit_next).
	mut m := &st.metrics[metric_idx]
	mut sr := &m.series[series_idx]
	mut slot := &s.slots[slot_idx]
	preview_after_self := (sr.hist_sum + slot.hist_sum) + value
	rem_leased := if sr.hist_sum_leased_mag > slot.hist_sum_mag_limit {
		math.nextafter(sr.hist_sum_leased_mag - slot.hist_sum_mag_limit, math.inf(1))
	} else {
		0.0
	}
	other_leased_shards := sr.hist_sum_leased_shards - if slot.hist_sum_mag_limit > 0.0 {
		1
	} else {
		0
	}
	need_all := (sr.hist_count_credit_avail + slot.hist_count_credit) == 0
		|| math.is_nan(preview_after_self) || math.is_inf(preview_after_self, 0)
		|| (other_leased_shards > 0 && math.abs(preview_after_self) + rem_leased > hist_sum_grant_bound)

	mut commit_next := 0.0
	if need_all {
		flush_series_hist_all_locked(mut st, metric_idx, series_idx)
		commit_next = sr.hist_sum + value
	} else {
		return_hist_mag_lease(mut sr, mut slot)
		if slot.hist_count > 0 {
			merge_hist_slot_into_series(mut sr, slot)
			reset_hist_slot_deltas(mut slot)
		}
		if slot.hist_count_credit > 0 {
			sr.hist_count_credit_avail += slot.hist_count_credit
			slot.hist_count_credit = 0
		}
		if slot.pending_hh_obs > 0 {
			if st.cfg.enable_heavy_hitters && st.cfg.heavy_hitters.scope == .all_accepted {
				hh_observe_entries_weighted(mut m.hh, st.cfg.heavy_hitters, sr.labels,
					sr.label_hash, slot.pending_hh_obs)
			}
			slot.pending_hh_obs = 0
		}
		commit_next = sr.hist_sum + value
	}
	if sr.hist_count == 0 {
		sr.hist_min = value
		sr.hist_max = value
	} else {
		if value < sr.hist_min {
			sr.hist_min = value
		}
		if value > sr.hist_max {
			sr.hist_max = value
		}
	}
	sr.hist_count++
	sr.hist_count_credit_avail--
	sr.hist_sum = commit_next
	sr.hist_buckets[bin]++
	st.total_observations++
	if st.cfg.enable_heavy_hitters && st.cfg.heavy_hitters.scope == .all_accepted {
		hh_observe_entries_weighted(mut m.hh, st.cfg.heavy_hitters, sr.labels, sr.label_hash,
			1)
	}
	slot.hist_count_credit = grant_hist_count_lease(mut sr)
	slot.hist_sum_mag_limit = grant_hist_sum_lease(mut sr)
}

// histogram_observe records a finite observation into the histogram series identified
// by (h, labels) via this worker shard. Cached admitted normal series accumulate locally
// without contending on the global registry mutex.
pub fn (s WorkerMeterShard) histogram_observe(h HistogramHandle, value f64, labels []Label) ! {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized worker meter shard')
	}
	mut st_s := unsafe { &WorkerShardState(s.state) }
	if !h.valid || h.state_addr == 0 || h.state_addr != st_s.st_addr || h.birth_ns != st_s.birth_ns
		|| h.metric_idx < 0 || h.metric_idx >= st_s.cfg.max_metrics {
		return errors.new_literal(err_invalid_handle, .invalid_input, 'invalid or cross-registry handle')
	}
	cached_kind := st_s.metric_kinds[h.metric_idx]
	if cached_kind == .unset {
		shard_histogram_cold_path(mut st_s, h, value, labels)!
		return
	}
	if cached_kind != .histogram {
		return errors.new_literal(err_invalid_handle, .invalid_input, 'handle kind mismatch')
	}
	if stdatomic.load_i64(&st_s.reg.closed_flag) != 0 {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if math.is_nan(value) || math.is_inf(value, 0) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'histogram observation must be finite')
	}
	mut slot_idx := -1
	if labels.len == 0 {
		slot_idx = st_s.unlabeled_slot[h.metric_idx]
	} else {
		n := validate_and_sort_labels_into(labels, st_s.cfg, true, mut st_s.scratch_labels)!
		lh := hash_sorted_labels_n(st_s.scratch_labels, n, st_s.birth_ns)
		mh := shard_metric_key_hash(h.metric_idx, lh)
		slot_idx = shard_ht_lookup_private(st_s, h.metric_idx, st_s.scratch_labels, n, mh)
	}
	if slot_idx < 0 {
		shard_histogram_cold_path(mut st_s, h, value, labels)!
		return
	}
	bin := histogram_bin_index(st_s.metric_bounds[h.metric_idx], value)
	st_s.mtx.lock()
	if st_s.closed {
		st_s.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	mut slot := &st_s.slots[slot_idx]
	next_sum := slot.hist_sum + value
	if slot.hist_count_credit >= 1 && !math.is_nan(next_sum) && !math.is_inf(next_sum, 0)
		&& math.abs(next_sum) <= slot.hist_sum_mag_limit {
		if slot.hist_count == 0 {
			slot.hist_min = value
			slot.hist_max = value
		} else {
			if value < slot.hist_min {
				slot.hist_min = value
			}
			if value > slot.hist_max {
				slot.hist_max = value
			}
		}
		slot.hist_count++
		slot.hist_count_credit--
		slot.hist_sum = next_sum
		slot.hist_buckets[bin]++
		if st_s.track_hh_all {
			slot.pending_hh_obs++
		}
		st_s.pending_observations++
		st_s.mtx.unlock()
		return
	}
	st_s.mtx.unlock()
	shard_histogram_slow_path(mut st_s, h.metric_idx, slot_idx, value, bin)!
}

// flush merges all pending counter and histogram deltas from s into its owning MeterRegistry
// while keeping cached series slots and credit leases warm.
pub fn (s WorkerMeterShard) flush() ! {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized worker meter shard')
	}
	mut st_s := unsafe { &WorkerShardState(s.state) }
	mut st := st_s.reg
	st.mtx.lock()
	if st.closed {
		st.mtx.unlock()
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	st_s.mtx.lock()
	flush_shard_locked(mut st, mut st_s, false)
	st_s.mtx.unlock()
	st.mtx.unlock()
}

// destroy flushes any remaining pending deltas, returns unused credit leases, unlinks s
// from its MeterRegistry, and releases all shard heap resources idempotently.
// Must be called after worker quiescence.
pub fn (mut s WorkerMeterShard) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st_s := s.state
	s.state = unsafe { nil }
	mut st := st_s.reg
	st.mtx.lock()
	st_s.mtx.lock()
	st_s.alive = false
	st_s.closed = true
	flush_shard_locked(mut st, mut st_s, true)
	if st_s.prev != unsafe { nil } {
		st_s.prev.next = st_s.next
	} else {
		st.shards_head = st_s.next
	}
	if st_s.next != unsafe { nil } {
		st_s.next.prev = st_s.prev
	}
	st_s.prev = unsafe { nil }
	st_s.next = unsafe { nil }
	st_s.mtx.unlock()
	st.mtx.unlock()

	free_shard_state(mut st_s)

	remaining := stdatomic.sub_i64(&st.ref_count, 1)
	if remaining <= 0 {
		st.alive = false
		st.closed = true
		free_registry_state(mut st)
	}
}
