// Module meters provides Layer-1 bounded-cardinality metric instrumentation:
// monotonic u64 counters, finite f64 gauges, explicit-bucket histograms,
// label validation/redaction/canonicalization, and deterministic snapshots.
module meters

import base.errors
import math
import observe
import sync
import sync.stdatomic
import time

pub const err_invalid_config = 40201
pub const err_uninitialized = 40202
pub const err_closed = 40203
pub const err_invalid_name = 40204
pub const err_duplicate_metric = 40205
pub const err_invalid_handle = 40206
pub const err_invalid_label = 40207
pub const err_duplicate_label = 40208
pub const err_cardinality_exceeded = 40209
pub const err_metric_limit_exceeded = 40210
pub const err_invalid_buckets = 40211
pub const err_nan_or_inf = 40212
pub const err_overflow = 40213

const max_metric_name_bytes = 128
const max_metric_unit_bytes = 32
const max_metric_desc_bytes = 256
const max_u64_val = ~u64(0)

// CardinalityOverflowPolicy selects how unseen label series beyond configured caps are handled.
pub enum CardinalityOverflowPolicy {
	unset
	reject
	overflow_bucket
}

// InstrumentKind identifies the metric instrument family of a registered metric.
pub enum InstrumentKind {
	unset
	counter
	gauge
	histogram
}

// Label is a caller-supplied metric label key/value pair.
pub struct Label {
pub:
	key   string
	value string
}

// RegistryConfig configures bounds, redaction, overflow policy, and optional
// Space-Saving heavy-hitter diagnostics for a MeterRegistry.
pub struct RegistryConfig {
pub:
	max_metrics           int
	max_series_per_metric int
	max_total_series      int
	max_labels_per_series int
	max_label_key_bytes   int
	max_label_value_bytes int
	max_histogram_buckets int
	overflow_policy       CardinalityOverflowPolicy
	redactor              observe.RedactorRef
	enable_heavy_hitters  bool
	heavy_hitters         HeavyHitterConfig
}

// validate verifies that c has valid cardinality bounds, overflow policy,
// redactor, and consistent opt-in heavy-hitter configuration.
pub fn (c RegistryConfig) validate() ! {
	if c.max_metrics < 1 || c.max_series_per_metric < 1 || c.max_total_series < 1
		|| c.max_labels_per_series < 0 || c.max_label_key_bytes < 1
		|| c.max_label_value_bytes < 1 || c.max_histogram_buckets < 1
		|| c.overflow_policy == .unset || !c.redactor.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid registry configuration')
	}
	if c.redactor.replacement().len > c.max_label_value_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'redactor replacement exceeds max_label_value_bytes')
	}
	if c.overflow_policy == .overflow_bucket
		&& (c.max_series_per_metric < 2 || c.max_total_series < c.max_metrics) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'overflow_bucket requires max_series_per_metric >= 2 and max_total_series >= max_metrics')
	}
	if c.enable_heavy_hitters {
		c.heavy_hitters.validate()!
		if c.heavy_hitters.scope == .overflow_only && c.overflow_policy != .overflow_bucket {
			return errors.new_literal(err_invalid_config, .invalid_input, 'overflow_only heavy hitters require overflow_bucket policy')
		}
	} else {
		if c.heavy_hitters.scope != .unset || c.heavy_hitters.max_buckets != 0
			|| c.heavy_hitters.max_key_bytes != 0 || c.heavy_hitters.max_total_key_bytes != 0 {
			return errors.new_literal(err_invalid_config, .invalid_input, 'heavy_hitters fields must be zero when enable_heavy_hitters is false')
		}
	}
}

// RegistryStats reports point-in-time cardinality and observation counters for a MeterRegistry.
pub struct RegistryStats {
pub:
	metric_count           int
	total_series           int
	cardinality_rejections u64
	overflow_bucket_hits   u64
	total_observations     u64
}

// CounterHandle is an opaque, registry-bound handle to a registered monotonic u64 counter.
pub struct CounterHandle {
	state_addr u64
	birth_ns   u64
	metric_idx int
	valid      bool
}

// is_valid reports whether h was constructed as a non-zero CounterHandle.
pub fn (h CounterHandle) is_valid() bool {
	return h.valid && h.state_addr != 0 && h.metric_idx >= 0
}

// GaugeHandle is an opaque, registry-bound handle to a registered finite f64 gauge.
pub struct GaugeHandle {
	state_addr u64
	birth_ns   u64
	metric_idx int
	valid      bool
}

// is_valid reports whether h was constructed as a non-zero GaugeHandle.
pub fn (h GaugeHandle) is_valid() bool {
	return h.valid && h.state_addr != 0 && h.metric_idx >= 0
}

// HistogramHandle is an opaque, registry-bound handle to a registered explicit-bucket histogram.
pub struct HistogramHandle {
	state_addr u64
	birth_ns   u64
	metric_idx int
	valid      bool
}

// is_valid reports whether h was constructed as a non-zero HistogramHandle.
pub fn (h HistogramHandle) is_valid() bool {
	return h.valid && h.state_addr != 0 && h.metric_idx >= 0
}

// LabelEntry is an owned canonical label key/value entry inside snapshots.
pub struct LabelEntry {
pub:
	key   string
	value string
}

// SeriesSnapshot is an owned point-in-time snapshot of one metric series.
pub struct SeriesSnapshot {
pub:
	labels          []LabelEntry
	overflow_bucket bool
	counter_val     u64
	gauge_val       f64
	hist_count      u64
	hist_sum        f64
	hist_min        f64
	hist_max        f64
	hist_buckets    []u64
}

// MetricSnapshot is an owned point-in-time snapshot of one registered metric and its series.
pub struct MetricSnapshot {
pub:
	name        string
	unit        string
	description string
	kind        InstrumentKind
	bounds      []f64
	series      []SeriesSnapshot
}

// MeterSnapshot is an owned, deterministically sorted snapshot of all metrics in a MeterRegistry.
pub struct MeterSnapshot {
pub:
	metrics []MetricSnapshot
}

// destroy releases all heap allocations owned by s idempotently.
pub fn (mut s MeterSnapshot) destroy() {
	if s.metrics.cap == 0 && s.metrics.len == 0 {
		return
	}
	for i := 0; i < s.metrics.len; i++ {
		m := s.metrics[i]
		if m.name.len > 0 {
			unsafe { m.name.free() }
		}
		if m.unit.len > 0 {
			unsafe { m.unit.free() }
		}
		if m.description.len > 0 {
			unsafe { m.description.free() }
		}
		if m.bounds.cap > 0 {
			unsafe { m.bounds.free() }
		}
		for j := 0; j < m.series.len; j++ {
			sr := m.series[j]
			for k := 0; k < sr.labels.len; k++ {
				le := sr.labels[k]
				if le.key.len > 0 {
					unsafe { le.key.free() }
				}
				if le.value.len > 0 {
					unsafe { le.value.free() }
				}
			}
			if sr.labels.cap > 0 {
				unsafe { sr.labels.free() }
			}
			if sr.hist_buckets.cap > 0 {
				unsafe { sr.hist_buckets.free() }
			}
		}
		if m.series.cap > 0 {
			unsafe { m.series.free() }
		}
	}
	if s.metrics.cap > 0 {
		unsafe { s.metrics.free() }
	}
	unsafe {
		mut p := &s
		p.metrics = []MetricSnapshot{}
	}
}

struct SeriesData {
mut:
	labels          []LabelEntry
	overflow_bucket bool
	counter_val     u64
	gauge_val       f64
	hist_count      u64
	hist_sum        f64
	hist_min        f64
	hist_max        f64
	hist_buckets    []u64
}

struct MetricDef {
mut:
	name           string
	unit           string
	description    string
	kind           InstrumentKind
	bounds         []f64
	series         []SeriesData
	normal_count   int
	has_overflow   bool
	overflow_index int
	hh             HeavyHitterState
}

struct MeterRegistryState {
mut:
	ref_count              i64
	mtx                    &sync.Mutex = unsafe { nil }
	birth_ns               u64
	closed                 bool
	alive                  bool
	cfg                    RegistryConfig
	metrics                []MetricDef
	total_normal_series    int
	total_series           int
	cardinality_rejections u64
	overflow_bucket_hits   u64
	total_observations     u64
}

// MeterRegistry is a thread-safe, ref-counted handle to a bounded-cardinality metric registry.
pub struct MeterRegistry {
mut:
	state &MeterRegistryState = unsafe { nil }
}

fn has_control_bytes(s string) bool {
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

fn is_ascii_alpha(b u8) bool {
	return (b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`)
}

fn is_ascii_digit(b u8) bool {
	return b >= `0` && b <= `9`
}

fn is_valid_metric_name(name string) bool {
	if name == '' || name.len > max_metric_name_bytes {
		return false
	}
	b0 := name[0]
	if !is_ascii_alpha(b0) && b0 != `_` && b0 != `:` {
		return false
	}
	for i := 1; i < name.len; i++ {
		b := name[i]
		if !is_ascii_alpha(b) && !is_ascii_digit(b) && b != `_` && b != `:` {
			return false
		}
	}
	return true
}

fn is_valid_meta_text(s string, max_bytes int) bool {
	if s.len > max_bytes {
		return false
	}
	if !observe.is_valid_utf8(s) || has_control_bytes(s) {
		return false
	}
	return true
}

fn is_valid_label_key(key string, max_bytes int, is_histogram bool) bool {
	if key == '' || key.len > max_bytes {
		return false
	}
	if key.len >= 2 && key[0] == `_` && key[1] == `_` {
		return false
	}
	if is_histogram && key == 'le' {
		return false
	}
	b0 := key[0]
	if !is_ascii_alpha(b0) && b0 != `_` {
		return false
	}
	for i := 1; i < key.len; i++ {
		b := key[i]
		if !is_ascii_alpha(b) && !is_ascii_digit(b) && b != `_` {
			return false
		}
	}
	return true
}

fn eq_sub(s string, offset int, lit string) bool {
	if offset < 0 || offset + lit.len > s.len {
		return false
	}
	for i := 0; i < lit.len; i++ {
		if s[offset + i] != lit[i] {
			return false
		}
	}
	return true
}

fn is_hist_derived_name(candidate string, hist_name string) bool {
	if candidate.len <= hist_name.len {
		return false
	}
	for i := 0; i < hist_name.len; i++ {
		if candidate[i] != hist_name[i] {
			return false
		}
	}
	rem := candidate.len - hist_name.len
	if rem == 7 && eq_sub(candidate, hist_name.len, '_bucket') {
		return true
	}
	if rem == 4 && eq_sub(candidate, hist_name.len, '_sum') {
		return true
	}
	if rem == 6 && eq_sub(candidate, hist_name.len, '_count') {
		return true
	}
	return false
}

fn validate_bounds(bounds []f64, max_buckets int) bool {
	if bounds.len < 1 || bounds.len > max_buckets {
		return false
	}
	for i := 0; i < bounds.len; i++ {
		b := bounds[i]
		if math.is_nan(b) || math.is_inf(b, 0) {
			return false
		}
		if i > 0 && !(bounds[i - 1] < b) {
			return false
		}
	}
	return true
}

fn validate_and_sort_labels(labels []Label, cfg RegistryConfig, is_histogram bool) ![]Label {
	if labels.len > cfg.max_labels_per_series {
		return errors.new_literal(err_invalid_label, .invalid_input, 'too many labels on series')
	}
	max_in := cfg.redactor.max_input_bytes()
	rep := cfg.redactor.replacement()
	mut sorted := []Label{cap: labels.len}
	mut ok := false
	defer {
		if !ok && sorted.cap > 0 {
			unsafe { sorted.free() }
		}
	}
	for i := 0; i < labels.len; i++ {
		lbl := labels[i]
		if !is_valid_label_key(lbl.key, cfg.max_label_key_bytes, is_histogram) {
			return errors.new_literal(err_invalid_label, .invalid_input, 'invalid label key')
		}
		if cfg.redactor.is_sensitive_text(lbl.key) {
			return errors.new_literal(err_invalid_label, .invalid_input, 'label key contains sensitive value pattern')
		}
		if lbl.value.len > max_in || !observe.is_valid_utf8(lbl.value)
			|| has_control_bytes(lbl.value) {
			return errors.new_literal(err_invalid_label, .invalid_input, 'invalid label value')
		}
		mut eff_val := lbl.value
		if cfg.redactor.is_sensitive_key(lbl.key) || cfg.redactor.is_sensitive_text(lbl.value) {
			eff_val = rep
		} else if lbl.value.len > cfg.max_label_value_bytes {
			return errors.new_literal(err_invalid_label, .invalid_input, 'label value exceeds max_label_value_bytes')
		}
		sorted << Label{
			key:   lbl.key
			value: eff_val
		}
		mut j := sorted.len - 1
		for j > 0 && sorted[j - 1].key > sorted[j].key {
			tmp := sorted[j - 1]
			sorted[j - 1] = sorted[j]
			sorted[j] = tmp
			j--
		}
	}
	for i := 1; i < sorted.len; i++ {
		if sorted[i - 1].key == sorted[i].key {
			return errors.new_literal(err_duplicate_label, .conflict, 'duplicate label key')
		}
	}
	ok = true
	return sorted
}

fn labels_match(existing []LabelEntry, sorted []Label) bool {
	if existing.len != sorted.len {
		return false
	}
	for i := 0; i < sorted.len; i++ {
		if existing[i].key != sorted[i].key || existing[i].value != sorted[i].value {
			return false
		}
	}
	return true
}

fn find_normal_series(series []SeriesData, sorted []Label) int {
	for i := 0; i < series.len; i++ {
		if !series[i].overflow_bucket && labels_match(series[i].labels, sorted) {
			return i
		}
	}
	return -1
}

fn clone_str(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

fn clone_label_entries(sorted []Label) []LabelEntry {
	mut out := []LabelEntry{cap: sorted.len}
	for i := 0; i < sorted.len; i++ {
		out << LabelEntry{
			key:   clone_str(sorted[i].key)
			value: clone_str(sorted[i].value)
		}
	}
	return out
}

fn clone_overflow_labels() []LabelEntry {
	mut out := []LabelEntry{cap: 1}
	out << LabelEntry{
		key:   '__overflow__'.clone()
		value: 'true'.clone()
	}
	return out
}

fn histogram_bin_index(bounds []f64, value f64) int {
	for i := 0; i < bounds.len; i++ {
		if value <= bounds[i] {
			return i
		}
	}
	return bounds.len
}

fn compare_label_tuples(a []LabelEntry, b []LabelEntry) int {
	min_len := if a.len < b.len { a.len } else { b.len }
	for i := 0; i < min_len; i++ {
		if a[i].key < b[i].key {
			return -1
		}
		if a[i].key > b[i].key {
			return 1
		}
		if a[i].value < b[i].value {
			return -1
		}
		if a[i].value > b[i].value {
			return 1
		}
	}
	if a.len < b.len {
		return -1
	}
	if a.len > b.len {
		return 1
	}
	return 0
}

fn free_series_data(mut sr SeriesData) {
	for i := 0; i < sr.labels.len; i++ {
		if sr.labels[i].key.len > 0 {
			unsafe { sr.labels[i].key.free() }
		}
		if sr.labels[i].value.len > 0 {
			unsafe { sr.labels[i].value.free() }
		}
	}
	if sr.labels.cap > 0 {
		unsafe { sr.labels.free() }
	}
	if sr.hist_buckets.cap > 0 {
		unsafe { sr.hist_buckets.free() }
	}
}

fn free_registry_state(mut st MeterRegistryState) {
	for i := 0; i < st.metrics.len; i++ {
		mut m := &st.metrics[i]
		if m.name.len > 0 {
			unsafe { m.name.free() }
		}
		if m.unit.len > 0 {
			unsafe { m.unit.free() }
		}
		if m.description.len > 0 {
			unsafe { m.description.free() }
		}
		if m.bounds.cap > 0 {
			unsafe { m.bounds.free() }
		}
		for j := 0; j < m.series.len; j++ {
			free_series_data(mut m.series[j])
		}
		if m.series.cap > 0 {
			unsafe { m.series.free() }
		}
		free_heavy_hitter_state(mut m.hh)
	}
	if st.metrics.cap > 0 {
		unsafe { st.metrics.free() }
	}
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	unsafe { free(st) }
}

// new_registry constructs a validated MeterRegistry with bounded cardinality.
pub fn new_registry(cfg RegistryConfig) !MeterRegistry {
	cfg.validate()!
	st := &MeterRegistryState{
		ref_count:              1
		mtx:                    sync.new_mutex()
		birth_ns:               u64(time.sys_mono_now())
		closed:                 false
		alive:                  true
		cfg:                    cfg
		metrics:                []MetricDef{cap: cfg.max_metrics}
		total_normal_series:    0
		total_series:           0
		cardinality_rejections: 0
		overflow_bucket_hits:   0
		total_observations:     0
	}
	return MeterRegistry{
		state: st
	}
}

// clone_handle returns an additional ref-counted handle to the same registry.
pub fn (r MeterRegistry) clone_handle() !MeterRegistry {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	stdatomic.add_i64(&st.ref_count, 1)
	return MeterRegistry{
		state: st
	}
}

fn (r MeterRegistry) register_metric_locked(mut st MeterRegistryState, name string, unit string, description string, kind InstrumentKind, bounds []f64) !int {
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if !is_valid_metric_name(name) || !is_valid_meta_text(unit, max_metric_unit_bytes)
		|| !is_valid_meta_text(description, max_metric_desc_bytes) {
		return errors.new_literal(err_invalid_name, .invalid_input, 'invalid metric name, unit, or description')
	}
	if kind == .histogram && !validate_bounds(bounds, st.cfg.max_histogram_buckets) {
		return errors.new_literal(err_invalid_buckets, .invalid_input, 'invalid histogram bounds')
	}
	for i := 0; i < st.metrics.len; i++ {
		existing := st.metrics[i]
		if existing.name == name {
			return errors.new_literal(err_duplicate_metric, .conflict, 'duplicate metric name')
		}
		if existing.kind == .histogram && is_hist_derived_name(name, existing.name) {
			return errors.new_literal(err_duplicate_metric, .conflict, 'metric name collides with histogram suffix')
		}
		if kind == .histogram && is_hist_derived_name(existing.name, name) {
			return errors.new_literal(err_duplicate_metric, .conflict, 'histogram suffix collides with existing metric')
		}
	}
	if st.metrics.len >= st.cfg.max_metrics {
		return errors.new_literal(err_metric_limit_exceeded, .limit_exceeded, 'max_metrics limit exceeded')
	}
	mut cloned_bounds := []f64{cap: bounds.len}
	for i := 0; i < bounds.len; i++ {
		cloned_bounds << bounds[i]
	}
	idx := st.metrics.len
	st.metrics << MetricDef{
		name:           name.clone()
		unit:           unit.clone()
		description:    description.clone()
		kind:           kind
		bounds:         cloned_bounds
		series:         []SeriesData{cap: st.cfg.max_series_per_metric}
		normal_count:   0
		has_overflow:   false
		overflow_index: -1
	}
	return idx
}

// register_counter registers a monotonic u64 counter metric.
pub fn (r MeterRegistry) register_counter(name string, unit string, description string) !CounterHandle {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	idx := r.register_metric_locked(mut st, name, unit, description, .counter, []f64{})!
	return CounterHandle{
		state_addr: u64(voidptr(st))
		birth_ns:   st.birth_ns
		metric_idx: idx
		valid:      true
	}
}

// register_gauge registers a finite f64 gauge metric.
pub fn (r MeterRegistry) register_gauge(name string, unit string, description string) !GaugeHandle {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	idx := r.register_metric_locked(mut st, name, unit, description, .gauge, []f64{})!
	return GaugeHandle{
		state_addr: u64(voidptr(st))
		birth_ns:   st.birth_ns
		metric_idx: idx
		valid:      true
	}
}

// register_histogram registers an explicit-bucket histogram metric.
pub fn (r MeterRegistry) register_histogram(name string, unit string, description string, bounds []f64) !HistogramHandle {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	idx := r.register_metric_locked(mut st, name, unit, description, .histogram, bounds)!
	return HistogramHandle{
		state_addr: u64(voidptr(st))
		birth_ns:   st.birth_ns
		metric_idx: idx
		valid:      true
	}
}

fn validate_handle_locked(st &MeterRegistryState, state_addr u64, birth_ns u64, metric_idx int, valid bool, expected InstrumentKind) ! {
	if !valid || state_addr == 0 || state_addr != u64(voidptr(st)) || birth_ns != st.birth_ns
		|| metric_idx < 0 || metric_idx >= st.metrics.len {
		return errors.new_literal(err_invalid_handle, .invalid_input, 'invalid or cross-registry handle')
	}
	if st.metrics[metric_idx].kind != expected {
		return errors.new_literal(err_invalid_handle, .invalid_input, 'handle kind mismatch')
	}
}

fn (r MeterRegistry) admit_or_lookup_series_locked(mut st MeterRegistryState, metric_idx int, sorted []Label) !(int, bool) {
	mut m := &st.metrics[metric_idx]
	existing_idx := find_normal_series(m.series, sorted)
	if existing_idx >= 0 {
		return existing_idx, false
	}
	normal_per_metric := if st.cfg.overflow_policy == .overflow_bucket {
		st.cfg.max_series_per_metric - 1
	} else {
		st.cfg.max_series_per_metric
	}
	normal_global := if st.cfg.overflow_policy == .overflow_bucket {
		st.cfg.max_total_series - st.cfg.max_metrics
	} else {
		st.cfg.max_total_series
	}
	if m.normal_count < normal_per_metric && st.total_normal_series < normal_global {
		return -1, false
	}
	if st.cfg.overflow_policy == .reject {
		st.cardinality_rejections++
		return errors.new_literal(err_cardinality_exceeded, .limit_exceeded, 'cardinality limit exceeded')
	}
	if m.has_overflow {
		return m.overflow_index, true
	}
	return -2, true
}

// counter_add adds delta to the counter series identified by (h, labels).
pub fn (r MeterRegistry) counter_add(h CounterHandle, delta u64, labels []Label) ! {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_handle_locked(st, h.state_addr, h.birth_ns, h.metric_idx, h.valid, .counter)!
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	sorted := validate_and_sort_labels(labels, st.cfg, false)!
	defer {
		if sorted.cap > 0 {
			unsafe { sorted.free() }
		}
	}
	target_idx, is_ov := r.admit_or_lookup_series_locked(mut st, h.metric_idx, sorted)!
	mut m := &st.metrics[h.metric_idx]
	if target_idx >= 0 {
		cur := m.series[target_idx].counter_val
		if cur > max_u64_val - delta {
			return errors.new_literal(err_overflow, .limit_exceeded, 'counter u64 overflow')
		}
		m.series[target_idx].counter_val = cur + delta
		if is_ov {
			st.overflow_bucket_hits++
		}
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, is_ov, st.birth_ns)
		return
	}
	if target_idx == -1 {
		m.series << SeriesData{
			labels:          clone_label_entries(sorted)
			overflow_bucket: false
			counter_val:     delta
		}
		m.normal_count++
		st.total_normal_series++
		st.total_series++
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, false, st.birth_ns)
		return
	}
	m.overflow_index = m.series.len
	m.has_overflow = true
	m.series << SeriesData{
		labels:          clone_overflow_labels()
		overflow_bucket: true
		counter_val:     delta
	}
	st.total_series++
	st.overflow_bucket_hits++
	st.total_observations++
	maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, true, st.birth_ns)
}

// counter_inc increments the counter series identified by (h, labels) by 1.
pub fn (r MeterRegistry) counter_inc(h CounterHandle, labels []Label) ! {
	return r.counter_add(h, 1, labels)
}

// gauge_set sets the gauge series identified by (h, labels) to finite value.
pub fn (r MeterRegistry) gauge_set(h GaugeHandle, value f64, labels []Label) ! {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_handle_locked(st, h.state_addr, h.birth_ns, h.metric_idx, h.valid, .gauge)!
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if math.is_nan(value) || math.is_inf(value, 0) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'gauge value must be finite')
	}
	sorted := validate_and_sort_labels(labels, st.cfg, false)!
	defer {
		if sorted.cap > 0 {
			unsafe { sorted.free() }
		}
	}
	target_idx, is_ov := r.admit_or_lookup_series_locked(mut st, h.metric_idx, sorted)!
	mut m := &st.metrics[h.metric_idx]
	if target_idx >= 0 {
		m.series[target_idx].gauge_val = value
		if is_ov {
			st.overflow_bucket_hits++
		}
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, is_ov, st.birth_ns)
		return
	}
	if target_idx == -1 {
		m.series << SeriesData{
			labels:          clone_label_entries(sorted)
			overflow_bucket: false
			gauge_val:       value
		}
		m.normal_count++
		st.total_normal_series++
		st.total_series++
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, false, st.birth_ns)
		return
	}
	m.overflow_index = m.series.len
	m.has_overflow = true
	m.series << SeriesData{
		labels:          clone_overflow_labels()
		overflow_bucket: true
		gauge_val:       value
	}
	st.total_series++
	st.overflow_bucket_hits++
	st.total_observations++
	maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, true, st.birth_ns)
}

// gauge_add adds finite delta to the gauge series identified by (h, labels).
pub fn (r MeterRegistry) gauge_add(h GaugeHandle, delta f64, labels []Label) ! {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	validate_handle_locked(st, h.state_addr, h.birth_ns, h.metric_idx, h.valid, .gauge)!
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'registry is closed')
	}
	if math.is_nan(delta) || math.is_inf(delta, 0) {
		return errors.new_literal(err_nan_or_inf, .invalid_input, 'gauge delta must be finite')
	}
	sorted := validate_and_sort_labels(labels, st.cfg, false)!
	defer {
		if sorted.cap > 0 {
			unsafe { sorted.free() }
		}
	}
	target_idx, is_ov := r.admit_or_lookup_series_locked(mut st, h.metric_idx, sorted)!
	mut m := &st.metrics[h.metric_idx]
	if target_idx >= 0 {
		next := m.series[target_idx].gauge_val + delta
		if math.is_nan(next) || math.is_inf(next, 0) {
			return errors.new_literal(err_nan_or_inf, .invalid_input, 'gauge addition overflowed to non-finite')
		}
		m.series[target_idx].gauge_val = next
		if is_ov {
			st.overflow_bucket_hits++
		}
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, is_ov, st.birth_ns)
		return
	}
	if target_idx == -1 {
		m.series << SeriesData{
			labels:          clone_label_entries(sorted)
			overflow_bucket: false
			gauge_val:       0.0 + delta
		}
		m.normal_count++
		st.total_normal_series++
		st.total_series++
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, false, st.birth_ns)
		return
	}
	m.overflow_index = m.series.len
	m.has_overflow = true
	m.series << SeriesData{
		labels:          clone_overflow_labels()
		overflow_bucket: true
		gauge_val:       0.0 + delta
	}
	st.total_series++
	st.overflow_bucket_hits++
	st.total_observations++
	maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, true, st.birth_ns)
}

// histogram_observe records a finite observation into the histogram series identified by (h, labels).
pub fn (r MeterRegistry) histogram_observe(h HistogramHandle, value f64, labels []Label) ! {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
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
	sorted := validate_and_sort_labels(labels, st.cfg, true)!
	defer {
		if sorted.cap > 0 {
			unsafe { sorted.free() }
		}
	}
	target_idx, is_ov := r.admit_or_lookup_series_locked(mut st, h.metric_idx, sorted)!
	mut m := &st.metrics[h.metric_idx]
	bin := histogram_bin_index(m.bounds, value)
	if target_idx >= 0 {
		mut sr := &m.series[target_idx]
		if sr.hist_count == max_u64_val {
			return errors.new_literal(err_overflow, .limit_exceeded, 'histogram count overflow')
		}
		next_sum := sr.hist_sum + value
		if math.is_nan(next_sum) || math.is_inf(next_sum, 0) {
			return errors.new_literal(err_nan_or_inf, .invalid_input, 'histogram sum overflowed to non-finite')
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
		sr.hist_sum = next_sum
		sr.hist_buckets[bin]++
		if is_ov {
			st.overflow_bucket_hits++
		}
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, is_ov, st.birth_ns)
		return
	}
	mut buckets := []u64{len: m.bounds.len + 1, init: 0}
	buckets[bin] = 1
	if target_idx == -1 {
		m.series << SeriesData{
			labels:          clone_label_entries(sorted)
			overflow_bucket: false
			hist_count:      1
			hist_sum:        value
			hist_min:        value
			hist_max:        value
			hist_buckets:    buckets
		}
		m.normal_count++
		st.total_normal_series++
		st.total_series++
		st.total_observations++
		maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, false, st.birth_ns)
		return
	}
	m.overflow_index = m.series.len
	m.has_overflow = true
	m.series << SeriesData{
		labels:          clone_overflow_labels()
		overflow_bucket: true
		hist_count:      1
		hist_sum:        value
		hist_min:        value
		hist_max:        value
		hist_buckets:    buckets
	}
	st.total_series++
	st.overflow_bucket_hits++
	st.total_observations++
	maybe_record_heavy_hitter(mut m.hh, st.cfg, sorted, true, st.birth_ns)
}

fn clone_series_snapshot(sr SeriesData) SeriesSnapshot {
	mut lbls := []LabelEntry{cap: sr.labels.len}
	for i := 0; i < sr.labels.len; i++ {
		lbls << LabelEntry{
			key:   clone_str(sr.labels[i].key)
			value: clone_str(sr.labels[i].value)
		}
	}
	mut buckets := []u64{cap: sr.hist_buckets.len}
	for i := 0; i < sr.hist_buckets.len; i++ {
		buckets << sr.hist_buckets[i]
	}
	return SeriesSnapshot{
		labels:          lbls
		overflow_bucket: sr.overflow_bucket
		counter_val:     sr.counter_val
		gauge_val:       sr.gauge_val
		hist_count:      sr.hist_count
		hist_sum:        sr.hist_sum
		hist_min:        sr.hist_min
		hist_max:        sr.hist_max
		hist_buckets:    buckets
	}
}

// snapshot returns an owned, deterministically sorted MeterSnapshot (readable even after close()).
pub fn (r MeterRegistry) snapshot() !MeterSnapshot {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized meter registry')
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	mut m_order := []int{cap: st.metrics.len}
	defer {
		if m_order.cap > 0 {
			unsafe { m_order.free() }
		}
	}
	for i := 0; i < st.metrics.len; i++ {
		m_order << i
		mut j := m_order.len - 1
		for j > 0 && st.metrics[m_order[j - 1]].name > st.metrics[m_order[j]].name {
			tmp := m_order[j - 1]
			m_order[j - 1] = m_order[j]
			m_order[j] = tmp
			j--
		}
	}
	mut metrics_out := []MetricSnapshot{cap: st.metrics.len}
	for mi := 0; mi < m_order.len; mi++ {
		m := st.metrics[m_order[mi]]
		mut s_order := []int{cap: m.series.len}
		for si := 0; si < m.series.len; si++ {
			s_order << si
			mut j := s_order.len - 1
			for j > 0
				&& compare_label_tuples(m.series[s_order[j - 1]].labels, m.series[s_order[j]].labels) > 0 {
				tmp := s_order[j - 1]
				s_order[j - 1] = s_order[j]
				s_order[j] = tmp
				j--
			}
		}
		mut series_out := []SeriesSnapshot{cap: m.series.len}
		for si := 0; si < s_order.len; si++ {
			series_out << clone_series_snapshot(m.series[s_order[si]])
		}
		if s_order.cap > 0 {
			unsafe { s_order.free() }
		}
		mut bounds_out := []f64{cap: m.bounds.len}
		for bi := 0; bi < m.bounds.len; bi++ {
			bounds_out << m.bounds[bi]
		}
		metrics_out << MetricSnapshot{
			name:        clone_str(m.name)
			unit:        clone_str(m.unit)
			description: clone_str(m.description)
			kind:        m.kind
			bounds:      bounds_out
			series:      series_out
		}
	}
	return MeterSnapshot{
		metrics: metrics_out
	}
}

// stats returns a point-in-time copy of registry statistics.
pub fn (r MeterRegistry) stats() RegistryStats {
	if r.state == unsafe { nil } || !r.state.alive {
		return RegistryStats{}
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return RegistryStats{
		metric_count:           st.metrics.len
		total_series:           st.total_series
		cardinality_rejections: st.cardinality_rejections
		overflow_bucket_hits:   st.overflow_bucket_hits
		total_observations:     st.total_observations
	}
}

// is_closed reports whether r has been closed (or is uninitialized).
pub fn (r MeterRegistry) is_closed() bool {
	if r.state == unsafe { nil } || !r.state.alive {
		return true
	}
	mut st := unsafe { &MeterRegistryState(r.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	return st.closed
}

// close marks the registry closed to new registrations and observations while preserving snapshots.
pub fn (mut r MeterRegistry) close() {
	if r.state == unsafe { nil } || !r.state.alive {
		return
	}
	mut st := r.state
	st.mtx.lock()
	st.closed = true
	st.mtx.unlock()
}

// destroy decrements the reference count and releases heap resources idempotently when it reaches 0.
pub fn (mut r MeterRegistry) destroy() {
	if r.state == unsafe { nil } {
		return
	}
	mut st := r.state
	r.state = unsafe { nil }
	remaining := stdatomic.sub_i64(&st.ref_count, 1)
	if remaining <= 0 {
		st.alive = false
		st.closed = true
		free_registry_state(mut st)
	}
}
