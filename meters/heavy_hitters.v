// Opt-in per-metric Space-Saving heavy-hitter diagnostic view for observe.meters.
// Preserves exact MeterSnapshot totals and .overflow_bucket semantics unchanged.
module meters

import base.errors

// Allocation-safety ceiling on Space-Saving buckets per metric:
// at k = 65536, structural storage (slots + heap + hash table) stays bounded
// (~6.5 MiB/metric) and next_pow2(2 * k) never overflows signed int.
const max_heavy_hitter_buckets = 65536

// HeavyHitterScope controls which accepted observations update the opt-in
// Space-Saving heavy-hitter diagnostic view.
pub enum HeavyHitterScope {
	unset
	overflow_only
	all_accepted
}

// HeavyHitterConfig configures the opt-in per-metric Space-Saving heavy-hitter
// diagnostic view. Zero values fail closed in validate().
pub struct HeavyHitterConfig {
pub:
	scope               HeavyHitterScope
	max_buckets         int
	max_key_bytes       int
	max_total_key_bytes int
}

// validate verifies that c has an explicit non-unset scope and positive,
// consistent bucket and key-byte bounds.
pub fn (c HeavyHitterConfig) validate() ! {
	if c.scope == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'heavy hitter scope must not be unset')
	}
	if c.max_buckets < 1 || c.max_buckets > max_heavy_hitter_buckets {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid heavy hitter max_buckets')
	}
	if c.max_key_bytes < 1 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid heavy hitter max_key_bytes')
	}
	if c.max_total_key_bytes < 1 || c.max_total_key_bytes < c.max_key_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'heavy hitter max_total_key_bytes must be >= max_key_bytes')
	}
}

// HeavyHitterEntry represents one approximate frequency bucket in a Space-Saving
// snapshot. Over the admitted stream of N = tracked_observations events:
//   count_est - error <= true_count <= count_est
// and error <= min_bucket_count <= N / max_buckets.
pub struct HeavyHitterEntry {
pub:
	labels    []LabelEntry
	count_est u64
	error     u64
	key_bytes int
}

// MetricHeavyHitters holds the approximate Space-Saving heavy-hitter view for a
// single registered metric.
pub struct MetricHeavyHitters {
pub:
	name                   string
	kind                   InstrumentKind
	max_buckets            int
	max_key_bytes          int
	max_total_key_bytes    int
	tracked_observations   u64
	dropped_oversized_keys u64
	dropped_byte_budget    u64
	min_bucket_count       u64
	total_key_bytes        int
	entries                []HeavyHitterEntry
}

// HeavyHitterSnapshot is an owned, deterministically sorted point-in-time copy
// of the opt-in Space-Saving heavy-hitter diagnostic view across a MeterRegistry.
pub struct HeavyHitterSnapshot {
pub:
	enabled bool
	scope   HeavyHitterScope
	metrics []MetricHeavyHitters
}

// destroy releases all heap allocations owned by s idempotently.
pub fn (mut s HeavyHitterSnapshot) destroy() {
	if s.metrics.cap == 0 && s.metrics.len == 0 {
		return
	}
	for i := 0; i < s.metrics.len; i++ {
		m := s.metrics[i]
		if m.name.len > 0 {
			unsafe { m.name.free() }
		}
		for j := 0; j < m.entries.len; j++ {
			e := m.entries[j]
			for k := 0; k < e.labels.len; k++ {
				le := e.labels[k]
				if le.key.len > 0 {
					unsafe { le.key.free() }
				}
				if le.value.len > 0 {
					unsafe { le.value.free() }
				}
			}
			if e.labels.cap > 0 {
				unsafe { e.labels.free() }
			}
		}
		if m.entries.cap > 0 {
			unsafe { m.entries.free() }
		}
	}
	if s.metrics.cap > 0 {
		unsafe { s.metrics.free() }
	}
	unsafe {
		mut p := &s
		p.metrics = []MetricHeavyHitters{}
	}
}

struct HeavyHitterBucket {
mut:
	labels    []LabelEntry
	key_hash  u64
	count_est u64
	error     u64
	seq       u64
	key_bytes int
	heap_pos  int
}

struct HeavyHitterState {
mut:
	slots                  []HeavyHitterBucket
	heap                   []int
	ht                     []int
	total_key_bytes        int
	tracked_observations   u64
	dropped_oversized_keys u64
	dropped_byte_budget    u64
	next_seq               u64
}

fn free_label_entries(mut labels []LabelEntry) {
	for i := 0; i < labels.len; i++ {
		if labels[i].key.len > 0 {
			unsafe { labels[i].key.free() }
		}
		if labels[i].value.len > 0 {
			unsafe { labels[i].value.free() }
		}
	}
	if labels.cap > 0 {
		unsafe { labels.free() }
	}
	labels = []LabelEntry{}
}

fn free_heavy_hitter_state(mut hh HeavyHitterState) {
	for i := 0; i < hh.slots.len; i++ {
		free_label_entries(mut hh.slots[i].labels)
	}
	if hh.slots.cap > 0 {
		unsafe { hh.slots.free() }
	}
	if hh.heap.cap > 0 {
		unsafe { hh.heap.free() }
	}
	if hh.ht.cap > 0 {
		unsafe { hh.ht.free() }
	}
	hh.slots = []HeavyHitterBucket{}
	hh.heap = []int{}
	hh.ht = []int{}
	hh.total_key_bytes = 0
}

fn hh_next_pow2_table_cap(k int) int {
	target := k * 2
	mut cap := 4
	for cap < target {
		cap *= 2
	}
	return cap
}

// hash_sorted_labels_n computes a per-registry seeded 64-bit FNV-1a + SplitMix64
// avalanche hash over the first n validated, sorted labels using unambiguous
// control-byte delimiters (0x00 and 0x01 are rejected from keys and values).
fn hash_sorted_labels_n(sorted []Label, n int, seed u64) u64 {
	mut h := u64(14695981039346656037) ^ seed
	for i := 0; i < n; i++ {
		k := sorted[i].key
		klen := k.len
		if klen > 0 {
			unsafe {
				kp := k.str
				for j := 0; j < klen; j++ {
					h ^= u64(kp[j])
					h *= u64(1099511628211)
				}
			}
		}
		h ^= u64(0x00)
		h *= u64(1099511628211)
		v := sorted[i].value
		vlen := v.len
		if vlen > 0 {
			unsafe {
				vp := v.str
				for j := 0; j < vlen; j++ {
					h ^= u64(vp[j])
					h *= u64(1099511628211)
				}
			}
		}
		h ^= u64(0x01)
		h *= u64(1099511628211)
	}
	h ^= h >> 30
	h *= u64(0xbf58476d1ce4e5b9)
	h ^= h >> 27
	h *= u64(0x94d049bb133111eb)
	h ^= h >> 31
	return h
}

fn hash_sorted_labels(sorted []Label, seed u64) u64 {
	return hash_sorted_labels_n(sorted, sorted.len, seed)
}

// label_tuple_bytes_bounded_n returns the sum of key and value UTF-8 byte lengths
// for sorted[0..n] if it is <= limit, or -1 if it exceeds limit (overflow-safe).
fn label_tuple_bytes_bounded_n(sorted []Label, n int, limit int) int {
	mut total := 0
	for i := 0; i < n; i++ {
		klen := sorted[i].key.len
		if klen > limit - total {
			return -1
		}
		total += klen
		vlen := sorted[i].value.len
		if vlen > limit - total {
			return -1
		}
		total += vlen
	}
	return total
}

fn label_entry_tuple_bytes_bounded(entries []LabelEntry, limit int) int {
	mut total := 0
	for i := 0; i < entries.len; i++ {
		klen := entries[i].key.len
		if klen > limit - total {
			return -1
		}
		total += klen
		vlen := entries[i].value.len
		if vlen > limit - total {
			return -1
		}
		total += vlen
	}
	return total
}

fn label_entries_match(a []LabelEntry, b []LabelEntry) bool {
	if a.len != b.len {
		return false
	}
	for i := 0; i < a.len; i++ {
		if a[i].key != b[i].key || a[i].value != b[i].value {
			return false
		}
	}
	return true
}

fn clone_existing_label_entries(src []LabelEntry) []LabelEntry {
	mut out := []LabelEntry{cap: src.len}
	for i := 0; i < src.len; i++ {
		out << LabelEntry{
			key:   clone_str(src[i].key)
			value: clone_str(src[i].value)
		}
	}
	return out
}

// hh_bucket_less orders the min-heap by smallest count_est first, breaking ties
// by largest error (lowest guaranteed count) and then oldest seq for determinism.
fn hh_bucket_less(a HeavyHitterBucket, b HeavyHitterBucket) bool {
	if a.count_est != b.count_est {
		return a.count_est < b.count_est
	}
	if a.error != b.error {
		return a.error > b.error
	}
	return a.seq < b.seq
}

fn hh_heap_swap(mut hh HeavyHitterState, i int, j int) {
	sid_i := hh.heap[i]
	sid_j := hh.heap[j]
	hh.heap[i] = sid_j
	hh.heap[j] = sid_i
	hh.slots[sid_j].heap_pos = i
	hh.slots[sid_i].heap_pos = j
}

fn hh_heap_sift_up(mut hh HeavyHitterState, start int) {
	mut idx := start
	for idx > 0 {
		parent := (idx - 1) / 2
		if hh_bucket_less(hh.slots[hh.heap[idx]], hh.slots[hh.heap[parent]]) {
			hh_heap_swap(mut hh, idx, parent)
			idx = parent
		} else {
			break
		}
	}
}

fn hh_heap_sift_down(mut hh HeavyHitterState, start int) {
	n := hh.heap.len
	mut idx := start
	for {
		left := 2 * idx + 1
		if left >= n {
			break
		}
		mut smallest := left
		right := left + 1
		if right < n && hh_bucket_less(hh.slots[hh.heap[right]], hh.slots[hh.heap[left]]) {
			smallest = right
		}
		if hh_bucket_less(hh.slots[hh.heap[smallest]], hh.slots[hh.heap[idx]]) {
			hh_heap_swap(mut hh, idx, smallest)
			idx = smallest
		} else {
			break
		}
	}
}

fn hh_ht_lookup_n(hh &HeavyHitterState, h u64, sorted []Label, n int) int {
	if hh.ht.len == 0 {
		return -1
	}
	mask := hh.ht.len - 1
	mut pos := int(h & u64(mask))
	for hh.ht[pos] != -1 {
		sid := hh.ht[pos]
		if hh.slots[sid].key_hash == h && labels_match_n(hh.slots[sid].labels, sorted, n) {
			return sid
		}
		pos = (pos + 1) & mask
	}
	return -1
}

fn hh_ht_lookup(hh &HeavyHitterState, h u64, sorted []Label) int {
	return hh_ht_lookup_n(hh, h, sorted, sorted.len)
}

fn hh_ht_lookup_entries(hh &HeavyHitterState, h u64, entries []LabelEntry) int {
	if hh.ht.len == 0 {
		return -1
	}
	mask := hh.ht.len - 1
	mut pos := int(h & u64(mask))
	for hh.ht[pos] != -1 {
		sid := hh.ht[pos]
		if hh.slots[sid].key_hash == h && label_entries_match(hh.slots[sid].labels, entries) {
			return sid
		}
		pos = (pos + 1) & mask
	}
	return -1
}

fn hh_ht_insert(mut hh HeavyHitterState, h u64, sid int) {
	mask := hh.ht.len - 1
	mut pos := int(h & u64(mask))
	for hh.ht[pos] != -1 {
		pos = (pos + 1) & mask
	}
	hh.ht[pos] = sid
}

// hh_ht_delete removes target_sid via backward-shift deletion (zero tombstones).
fn hh_ht_delete(mut hh HeavyHitterState, h u64, target_sid int) {
	cap := hh.ht.len
	mask := cap - 1
	mut pos := int(h & u64(mask))
	for hh.ht[pos] != -1 {
		if hh.ht[pos] == target_sid {
			break
		}
		pos = (pos + 1) & mask
	}
	if hh.ht[pos] != target_sid {
		return
	}
	mut hole := pos
	mut cur := (hole + 1) & mask
	for hh.ht[cur] != -1 {
		cur_sid := hh.ht[cur]
		ideal := int(hh.slots[cur_sid].key_hash & u64(mask))
		dist_hole := (hole - ideal + cap) & mask
		dist_cur := (cur - ideal + cap) & mask
		if dist_hole < dist_cur {
			hh.ht[hole] = cur_sid
			hole = cur
		}
		cur = (cur + 1) & mask
	}
	hh.ht[hole] = -1
}

fn hh_ensure_init(mut hh HeavyHitterState, k int) {
	if hh.ht.len > 0 {
		return
	}
	hh.slots = []HeavyHitterBucket{cap: k}
	hh.heap = []int{cap: k}
	hh.ht = []int{len: hh_next_pow2_table_cap(k), init: -1}
}

fn hh_observe_with_hash_n(mut hh HeavyHitterState, cfg HeavyHitterConfig, sorted []Label, n int, h u64) {
	if hh.tracked_observations == max_u64_val {
		return
	}
	hit_sid := hh_ht_lookup_n(&hh, h, sorted, n)
	if hit_sid >= 0 {
		hh.slots[hit_sid].count_est++
		hh_heap_sift_down(mut hh, hh.slots[hit_sid].heap_pos)
		hh.tracked_observations++
		return
	}
	key_bytes := label_tuple_bytes_bounded_n(sorted, n, cfg.max_key_bytes)
	if key_bytes < 0 {
		if hh.dropped_oversized_keys < max_u64_val {
			hh.dropped_oversized_keys++
		}
		return
	}
	if hh.slots.len < cfg.max_buckets {
		if key_bytes > cfg.max_total_key_bytes - hh.total_key_bytes {
			if hh.dropped_byte_budget < max_u64_val {
				hh.dropped_byte_budget++
			}
			return
		}
		hh_ensure_init(mut hh, cfg.max_buckets)
		sid := hh.slots.len
		hh.next_seq++
		hh.slots << HeavyHitterBucket{
			labels:    clone_label_entries_n(sorted, n)
			key_hash:  h
			count_est: 1
			error:     0
			seq:       hh.next_seq
			key_bytes: key_bytes
			heap_pos:  sid
		}
		hh.heap << sid
		hh_heap_sift_up(mut hh, sid)
		hh_ht_insert(mut hh, h, sid)
		hh.total_key_bytes += key_bytes
		hh.tracked_observations++
		return
	}
	min_sid := hh.heap[0]
	old_bytes := hh.slots[min_sid].key_bytes
	base_bytes := hh.total_key_bytes - old_bytes
	if key_bytes > cfg.max_total_key_bytes - base_bytes {
		if hh.dropped_byte_budget < max_u64_val {
			hh.dropped_byte_budget++
		}
		return
	}
	hh_ht_delete(mut hh, hh.slots[min_sid].key_hash, min_sid)
	free_label_entries(mut hh.slots[min_sid].labels)
	min_count := hh.slots[min_sid].count_est
	hh.next_seq++
	hh.slots[min_sid].labels = clone_label_entries_n(sorted, n)
	hh.slots[min_sid].key_hash = h
	hh.slots[min_sid].error = min_count
	hh.slots[min_sid].count_est = min_count + 1
	hh.slots[min_sid].seq = hh.next_seq
	hh.slots[min_sid].key_bytes = key_bytes
	hh.total_key_bytes = base_bytes + key_bytes
	hh_ht_insert(mut hh, h, min_sid)
	hh_heap_sift_down(mut hh, 0)
	hh.tracked_observations++
}

fn hh_observe_with_hash(mut hh HeavyHitterState, cfg HeavyHitterConfig, sorted []Label, h u64) {
	hh_observe_with_hash_n(mut hh, cfg, sorted, sorted.len, h)
}

fn hh_observe(mut hh HeavyHitterState, cfg HeavyHitterConfig, sorted []Label, seed u64) {
	hh_observe_with_hash_n(mut hh, cfg, sorted, sorted.len, hash_sorted_labels(sorted, seed))
}

fn hh_sat_add_u64(cur u64, delta u64) u64 {
	if cur > max_u64_val - delta {
		return max_u64_val
	}
	return cur + delta
}

// hh_observe_entries_weighted applies weight consecutive unit observations of
// canonical LabelEntry tuple entries in O(log k), preserving exact Space-Saving
// state and u64 saturation bounds.
fn hh_observe_entries_weighted(mut hh HeavyHitterState, cfg HeavyHitterConfig, entries []LabelEntry, h u64, weight u64) {
	if weight == 0 || hh.tracked_observations == max_u64_val {
		return
	}
	avail := max_u64_val - hh.tracked_observations
	eff_w := if weight > avail { avail } else { weight }
	hit_sid := hh_ht_lookup_entries(&hh, h, entries)
	if hit_sid >= 0 {
		hh.slots[hit_sid].count_est += eff_w
		hh_heap_sift_down(mut hh, hh.slots[hit_sid].heap_pos)
		hh.tracked_observations += eff_w
		return
	}
	key_bytes := label_entry_tuple_bytes_bounded(entries, cfg.max_key_bytes)
	if key_bytes < 0 {
		hh.dropped_oversized_keys = hh_sat_add_u64(hh.dropped_oversized_keys, weight)
		return
	}
	if hh.slots.len < cfg.max_buckets {
		if key_bytes > cfg.max_total_key_bytes - hh.total_key_bytes {
			hh.dropped_byte_budget = hh_sat_add_u64(hh.dropped_byte_budget, weight)
			return
		}
		hh_ensure_init(mut hh, cfg.max_buckets)
		sid := hh.slots.len
		hh.next_seq++
		hh.slots << HeavyHitterBucket{
			labels:    clone_existing_label_entries(entries)
			key_hash:  h
			count_est: eff_w
			error:     0
			seq:       hh.next_seq
			key_bytes: key_bytes
			heap_pos:  sid
		}
		hh.heap << sid
		hh_heap_sift_up(mut hh, sid)
		hh_ht_insert(mut hh, h, sid)
		hh.total_key_bytes += key_bytes
		hh.tracked_observations += eff_w
		return
	}
	min_sid := hh.heap[0]
	old_bytes := hh.slots[min_sid].key_bytes
	base_bytes := hh.total_key_bytes - old_bytes
	if key_bytes > cfg.max_total_key_bytes - base_bytes {
		hh.dropped_byte_budget = hh_sat_add_u64(hh.dropped_byte_budget, weight)
		return
	}
	hh_ht_delete(mut hh, hh.slots[min_sid].key_hash, min_sid)
	free_label_entries(mut hh.slots[min_sid].labels)
	min_count := hh.slots[min_sid].count_est
	hh.next_seq++
	hh.slots[min_sid].labels = clone_existing_label_entries(entries)
	hh.slots[min_sid].key_hash = h
	hh.slots[min_sid].error = min_count
	hh.slots[min_sid].count_est = min_count + eff_w
	hh.slots[min_sid].seq = hh.next_seq
	hh.slots[min_sid].key_bytes = key_bytes
	hh.total_key_bytes = base_bytes + key_bytes
	hh_ht_insert(mut hh, h, min_sid)
	hh_heap_sift_down(mut hh, 0)
	hh.tracked_observations += eff_w
}

fn maybe_record_heavy_hitter_n(mut hh HeavyHitterState, cfg RegistryConfig, sorted []Label, n int, h u64, is_overflow bool) {
	if !cfg.enable_heavy_hitters {
		return
	}
	if cfg.heavy_hitters.scope == .overflow_only && !is_overflow {
		return
	}
	hh_observe_with_hash_n(mut hh, cfg.heavy_hitters, sorted, n, h)
}

// hh_entry_order_before orders snapshot entries by count_est descending,
// tie-breaking by error ascending and then canonical labels ascending.
fn hh_entry_order_before(a HeavyHitterEntry, b HeavyHitterEntry) bool {
	if a.count_est != b.count_est {
		return a.count_est > b.count_est
	}
	if a.error != b.error {
		return a.error < b.error
	}
	return compare_label_tuples(a.labels, b.labels) < 0
}

// hh_entry_sift_down maintains a max-heap ordered by "comes later in snapshot"
// (hh_entry_order_before(parent, child)) for O(k log k) in-place heapsort.
fn hh_entry_sift_down(mut entries []HeavyHitterEntry, start int, limit int) {
	mut idx := start
	for {
		left := 2 * idx + 1
		if left >= limit {
			break
		}
		mut later := left
		right := left + 1
		if right < limit && hh_entry_order_before(entries[left], entries[right]) {
			later = right
		}
		if hh_entry_order_before(entries[idx], entries[later]) {
			tmp := entries[idx]
			entries[idx] = entries[later]
			entries[later] = tmp
			idx = later
		} else {
			break
		}
	}
}

fn sort_heavy_hitter_entries(mut entries []HeavyHitterEntry) {
	n := entries.len
	if n < 2 {
		return
	}
	for i := n / 2 - 1; i >= 0; i-- {
		hh_entry_sift_down(mut entries, i, n)
	}
	for end := n - 1; end > 0; end-- {
		tmp := entries[0]
		entries[0] = entries[end]
		entries[end] = tmp
		hh_entry_sift_down(mut entries, 0, end)
	}
}

fn hh_metric_sift_down(mut metrics []MetricHeavyHitters, start int, limit int) {
	mut idx := start
	for {
		left := 2 * idx + 1
		if left >= limit {
			break
		}
		mut later := left
		right := left + 1
		if right < limit && metrics[left].name < metrics[right].name {
			later = right
		}
		if metrics[idx].name < metrics[later].name {
			tmp := metrics[idx]
			metrics[idx] = metrics[later]
			metrics[later] = tmp
			idx = later
		} else {
			break
		}
	}
}

fn sort_metric_heavy_hitters(mut metrics []MetricHeavyHitters) {
	n := metrics.len
	if n < 2 {
		return
	}
	for i := n / 2 - 1; i >= 0; i-- {
		hh_metric_sift_down(mut metrics, i, n)
	}
	for end := n - 1; end > 0; end-- {
		tmp := metrics[0]
		metrics[0] = metrics[end]
		metrics[end] = tmp
		hh_metric_sift_down(mut metrics, 0, end)
	}
}

fn clone_heavy_hitter_entry(b HeavyHitterBucket) HeavyHitterEntry {
	mut lbls := []LabelEntry{cap: b.labels.len}
	for i := 0; i < b.labels.len; i++ {
		lbls << LabelEntry{
			key:   clone_str(b.labels[i].key)
			value: clone_str(b.labels[i].value)
		}
	}
	return HeavyHitterEntry{
		labels:    lbls
		count_est: b.count_est
		error:     b.error
		key_bytes: b.key_bytes
	}
}

fn clone_metric_heavy_hitters_unsorted(m MetricDef, cfg HeavyHitterConfig) MetricHeavyHitters {
	hh := m.hh
	n := hh.slots.len
	mut entries := []HeavyHitterEntry{cap: n}
	for i := 0; i < n; i++ {
		entries << clone_heavy_hitter_entry(hh.slots[i])
	}
	min_count := if n == cfg.max_buckets && hh.heap.len > 0 {
		hh.slots[hh.heap[0]].count_est
	} else {
		u64(0)
	}
	return MetricHeavyHitters{
		name:                   clone_str(m.name)
		kind:                   m.kind
		max_buckets:            cfg.max_buckets
		max_key_bytes:          cfg.max_key_bytes
		max_total_key_bytes:    cfg.max_total_key_bytes
		tracked_observations:   hh.tracked_observations
		dropped_oversized_keys: hh.dropped_oversized_keys
		dropped_byte_budget:    hh.dropped_byte_budget
		min_bucket_count:       min_count
		total_key_bytes:        hh.total_key_bytes
		entries:                entries
	}
}

// heavy_hitters_snapshot returns an owned, deterministically sorted snapshot of
// the opt-in Space-Saving heavy-hitter view (readable even after close()).
// Deep-copies state under the registry mutex and performs O(k log k) sorting
// after releasing the lock. When enable_heavy_hitters is false, returns an
// empty snapshot with enabled == false.
pub fn (r MeterRegistry) heavy_hitters_snapshot() !HeavyHitterSnapshot {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	if !st.cfg.enable_heavy_hitters {
		st.mtx.unlock()
		return HeavyHitterSnapshot{
			enabled: false
			scope:   .unset
		}
	}
	if st.cfg.heavy_hitters.scope == .all_accepted && st.shards_head != unsafe { nil } {
		flush_shards_heavy_hitters_locked(mut st)
	}
	scope := st.cfg.heavy_hitters.scope
	mut metrics_out := []MetricHeavyHitters{cap: st.metrics.len}
	for i := 0; i < st.metrics.len; i++ {
		metrics_out << clone_metric_heavy_hitters_unsorted(st.metrics[i], st.cfg.heavy_hitters)
	}
	st.mtx.unlock()

	sort_metric_heavy_hitters(mut metrics_out)
	for i := 0; i < metrics_out.len; i++ {
		mut entries := unsafe { metrics_out[i].entries }
		sort_heavy_hitter_entries(mut entries)
	}
	return HeavyHitterSnapshot{
		enabled: true
		scope:   scope
		metrics: metrics_out
	}
}
