// Module observe provides Layer-0 observability primitives without mandatory
// global singletons: ClockRef, W3C Trace Context Level 1, seeded IdGenerator,
// structured attributes, and policy-driven fail-closed Redactor.
module observe

import base.clock as bclock
import base.context as bctx
import base.errors
import math
import sync

pub const version = '0.3.0'
pub const trace_id_bytes = 16
pub const span_id_bytes = 8
pub const traceparent_v00_len = 55
pub const trace_flag_sampled = u8(0x01)

pub const err_invalid_config = 40001
pub const err_uninitialized = 40002
pub const err_invalid_input = 40003
pub const err_limit_exceeded = 40004
pub const err_invalid_traceparent = 40005
pub const err_unsupported_version = 40006
pub const err_buffer_too_small = 40007
pub const err_nan_or_inf = 40008
pub const err_invalid_clock = 40009

pub enum OverflowAction {
	unset
	reject
	truncate
}

pub enum AttrKind {
	unset
	str_val
	int_val
	uint_val
	float_val
	bool_val
	redacted
}

pub type WallNowFn = fn (voidptr) !bclock.Timestamp

enum ClockKind {
	unset
	system_utc
	system_local
	manual
	custom
}

// ClockRef is a zero-allocation borrowed handle providing wall and monotonic time.
pub struct ClockRef {
	kind      ClockKind
	manual_mc bclock.ManualClock
	wall_fn   WallNowFn = unsafe { nil }
	wall_data voidptr
	mono      bctx.MonotonicClockRef
}

// system_clock_ref constructs a ClockRef backed by OS wall and monotonic clocks.
// Accepts only .system_utc or .system_local.
pub fn system_clock_ref(source bclock.TimeSource) !ClockRef {
	if source != .system_utc && source != .system_local {
		return errors.new_literal(err_invalid_clock, .invalid_input, 'invalid system clock source')
	}
	kind := if source == .system_utc { ClockKind.system_utc } else { ClockKind.system_local }
	return ClockRef{
		kind:      kind
		wall_fn:   unsafe { nil }
		wall_data: unsafe { nil }
		mono:      bctx.system_monotonic_source()
	}
}

fn read_manual_mono_no_esc(mc bclock.ManualClock, mut out bctx.MonotonicClockRef) ! {
	out = mc.monotonic_source()!
}

fn read_manual_wall_no_esc(mc bclock.ManualClock, mut out bclock.Timestamp) ! {
	out = mc.now()!
}

// manual_clock_ref constructs a ClockRef bound to mc's internal heap state.
// Survives moving mc by value; caller must keep mc alive until all consumers are destroyed.
pub fn manual_clock_ref(mc bclock.ManualClock) !ClockRef {
	mut mono := bctx.MonotonicClockRef{}
	read_manual_mono_no_esc(mc, mut mono) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_clock, .invalid_input, 'uninitialized manual clock')
	}
	if !mono.is_valid() {
		return errors.new_literal(err_invalid_clock, .invalid_input, 'invalid manual clock monotonic source')
	}
	return ClockRef{
		kind:      .manual
		manual_mc: mc
		wall_fn:   unsafe { nil }
		wall_data: unsafe { nil }
		mono:      mono
	}
}

// custom_clock_ref constructs a ClockRef from a custom wall callback and MonotonicClockRef.
pub fn custom_clock_ref(wall_fn WallNowFn, wall_data voidptr, mono bctx.MonotonicClockRef) !ClockRef {
	if wall_fn == unsafe { nil } || !mono.is_valid() {
		return errors.new_literal(err_invalid_clock, .invalid_input, 'invalid custom clock callback or monotonic source')
	}
	return ClockRef{
		kind:      .custom
		wall_fn:   wall_fn
		wall_data: wall_data
		mono:      mono
	}
}

// is_valid reports whether c is initialized.
pub fn (c ClockRef) is_valid() bool {
	if c.kind == .unset || !c.mono.is_valid() {
		return false
	}
	if c.kind == .custom {
		return c.wall_fn != unsafe { nil }
	}
	return true
}

// now_wall reads the current civil Timestamp.
pub fn (c ClockRef) now_wall() !bclock.Timestamp {
	if !c.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized clock ref')
	}
	return match c.kind {
		.system_utc {
			sys := bclock.new_system_clock(.system_utc)!
			sys.now()
		}
		.system_local {
			sys := bclock.new_system_clock(.system_local)!
			sys.now()
		}
		.manual {
			mut ts := bclock.Timestamp{}
			read_manual_wall_no_esc(c.manual_mc, mut ts)!
			ts
		}
		.custom {
			c.wall_fn(c.wall_data)
		}
		.unset {
			errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized clock ref')
		}
	}
}

// now_mono_ns reads the current monotonic nanosecond timestamp.
pub fn (c ClockRef) now_mono_ns() !u64 {
	if !c.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized clock ref')
	}
	return c.mono.now_ns()
}

// mono_source returns the underlying MonotonicClockRef.
pub fn (c ClockRef) mono_source() bctx.MonotonicClockRef {
	return c.mono
}

// TraceId represents a non-zero 16-byte W3C Trace ID.
// Stored as big-endian (hi, lo) u64 halves (zero fixed-array fields for V 0.5.3 -gc none safety).
pub struct TraceId {
	hi    u64
	lo    u64
	valid bool
}

// SpanId represents a non-zero 8-byte W3C Span ID.
// Stored as a big-endian u64 (zero fixed-array fields for V 0.5.3 -gc none safety).
pub struct SpanId {
	val   u64
	valid bool
}

// TraceFlags represents the 8-bit W3C trace flags byte.
pub struct TraceFlags {
	bits u8
}

// TraceContext represents a validated W3C Trace Context Level 1 context.
pub struct TraceContext {
	ver       u8
	tid       TraceId
	sid       SpanId
	fl        TraceFlags
	is_remote bool
	valid     bool
}

fn u64_from_be_16_hi(b [16]u8) u64 {
	mut v := u64(0)
	for i := 0; i < 8; i++ {
		v = (v << 8) | u64(b[i])
	}
	return v
}

fn u64_from_be_16_lo(b [16]u8) u64 {
	mut v := u64(0)
	for i := 0; i < 8; i++ {
		v = (v << 8) | u64(b[8 + i])
	}
	return v
}

fn u64_from_be_8(b [8]u8) u64 {
	mut v := u64(0)
	for i := 0; i < 8; i++ {
		v = (v << 8) | u64(b[i])
	}
	return v
}

fn byte_of_u64_be(v u64, idx int) u8 {
	shift := u64((7 - idx) * 8)
	return u8((v >> shift) & 0xff)
}

fn parse_lower_hex_nibble(b u8) int {
	if b >= `0` && b <= `9` {
		return int(b - `0`)
	}
	if b >= `a` && b <= `f` {
		return int(b - `a`) + 10
	}
	return -1
}

fn parse_lower_hex_byte(s string, pos int) (u8, bool) {
	hi := parse_lower_hex_nibble(s[pos])
	lo := parse_lower_hex_nibble(s[pos + 1])
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return u8((hi << 4) | lo), true
}

fn hex_char(n u8) u8 {
	if n < 10 {
		return u8(`0` + n)
	}
	return u8(`a` + (n - 10))
}

fn write_hex_byte(mut buf []u8, pos int, val u8) {
	buf[pos] = hex_char(val >> 4)
	buf[pos + 1] = hex_char(val & 0x0f)
}

fn write_hex_byte_ptr(mut buf &u8, pos int, val u8) {
	unsafe {
		buf[pos] = hex_char(val >> 4)
		buf[pos + 1] = hex_char(val & 0x0f)
	}
}

fn alloc_string_from_bytes(src string, n int) string {
	if n <= 0 {
		return ''
	}
	mut buf := unsafe { malloc_noscan(n + 1) }
	if buf == unsafe { nil } {
		return ''
	}
	for i := 0; i < n; i++ {
		unsafe {
			buf[i] = src[i]
		}
	}
	unsafe {
		buf[n] = 0
		return tos(buf, n)
	}
}

// trace_id_from_bytes constructs a TraceId from 16 raw bytes, rejecting all-zero bytes.
pub fn trace_id_from_bytes(raw [16]u8) !TraceId {
	hi := u64_from_be_16_hi(raw)
	lo := u64_from_be_16_lo(raw)
	if hi == 0 && lo == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'all-zero trace id')
	}
	return TraceId{
		hi:    hi
		lo:    lo
		valid: true
	}
}

// parse_trace_id parses a 32-character lowercase hex string into a TraceId.
pub fn parse_trace_id(hex string) !TraceId {
	if hex.len != 32 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid trace id length')
	}
	mut raw := [16]u8{}
	for i := 0; i < 16; i++ {
		b, ok := parse_lower_hex_byte(hex, i * 2)
		if !ok {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid lowercase hex in trace id')
		}
		raw[i] = b
	}
	return trace_id_from_bytes(raw)
}

// is_valid reports whether id is non-zero and validly constructed.
pub fn (id TraceId) is_valid() bool {
	return id.valid && (id.hi != 0 || id.lo != 0)
}

// raw_bytes returns the 16-byte array representation of id.
pub fn (id TraceId) raw_bytes() [16]u8 {
	mut out := [16]u8{}
	for i := 0; i < 8; i++ {
		out[i] = byte_of_u64_be(id.hi, i)
		out[8 + i] = byte_of_u64_be(id.lo, i)
	}
	return out
}

// equals reports whether two valid TraceIds have identical bytes.
pub fn (id TraceId) equals(other TraceId) bool {
	return id.is_valid() && other.is_valid() && id.hi == other.hi && id.lo == other.lo
}

// format_hex_into writes the 32-byte lowercase hex representation into buf.
pub fn (id TraceId) format_hex_into(mut buf []u8) !int {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized trace id')
	}
	if buf.len < 32 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'buffer too small for trace id')
	}
	for i := 0; i < 8; i++ {
		write_hex_byte(mut buf, i * 2, byte_of_u64_be(id.hi, i))
		write_hex_byte(mut buf, 16 + i * 2, byte_of_u64_be(id.lo, i))
	}
	return 32
}

// format_hex returns a newly allocated 32-byte lowercase hex string.
pub fn (id TraceId) format_hex() !string {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized trace id')
	}
	mut buf := unsafe { malloc_noscan(33) }
	if buf == unsafe { nil } {
		return errors.new_literal(err_limit_exceeded, .internal, 'allocation failed')
	}
	for i := 0; i < 8; i++ {
		write_hex_byte_ptr(mut buf, i * 2, byte_of_u64_be(id.hi, i))
		write_hex_byte_ptr(mut buf, 16 + i * 2, byte_of_u64_be(id.lo, i))
	}
	unsafe {
		buf[32] = 0
		return tos(buf, 32)
	}
}

// span_id_from_bytes constructs a SpanId from 8 raw bytes, rejecting all-zero bytes.
pub fn span_id_from_bytes(raw [8]u8) !SpanId {
	v := u64_from_be_8(raw)
	if v == 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'all-zero span id')
	}
	return SpanId{
		val:   v
		valid: true
	}
}

// parse_span_id parses a 16-character lowercase hex string into a SpanId.
pub fn parse_span_id(hex string) !SpanId {
	if hex.len != 16 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid span id length')
	}
	mut raw := [8]u8{}
	for i := 0; i < 8; i++ {
		b, ok := parse_lower_hex_byte(hex, i * 2)
		if !ok {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid lowercase hex in span id')
		}
		raw[i] = b
	}
	return span_id_from_bytes(raw)
}

// is_valid reports whether id is non-zero and validly constructed.
pub fn (id SpanId) is_valid() bool {
	return id.valid && id.val != 0
}

// raw_bytes returns the 8-byte array representation of id.
pub fn (id SpanId) raw_bytes() [8]u8 {
	mut out := [8]u8{}
	for i := 0; i < 8; i++ {
		out[i] = byte_of_u64_be(id.val, i)
	}
	return out
}

// equals reports whether two valid SpanIds have identical bytes.
pub fn (id SpanId) equals(other SpanId) bool {
	return id.is_valid() && other.is_valid() && id.val == other.val
}

// format_hex_into writes the 16-byte lowercase hex representation into buf.
pub fn (id SpanId) format_hex_into(mut buf []u8) !int {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span id')
	}
	if buf.len < 16 {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'buffer too small for span id')
	}
	for i := 0; i < 8; i++ {
		write_hex_byte(mut buf, i * 2, byte_of_u64_be(id.val, i))
	}
	return 16
}

// format_hex returns a newly allocated 16-byte lowercase hex string.
pub fn (id SpanId) format_hex() !string {
	if !id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span id')
	}
	mut buf := unsafe { malloc_noscan(17) }
	if buf == unsafe { nil } {
		return errors.new_literal(err_limit_exceeded, .internal, 'allocation failed')
	}
	for i := 0; i < 8; i++ {
		write_hex_byte_ptr(mut buf, i * 2, byte_of_u64_be(id.val, i))
	}
	unsafe {
		buf[16] = 0
		return tos(buf, 16)
	}
}

// trace_flags constructs a TraceFlags value from raw bits.
pub fn trace_flags(bits u8) TraceFlags {
	return TraceFlags{
		bits: bits
	}
}

// raw returns the 8-bit trace flags byte.
pub fn (f TraceFlags) raw() u8 {
	return f.bits
}

// is_sampled reports whether bit 0 (0x01) is set.
pub fn (f TraceFlags) is_sampled() bool {
	return (f.bits & trace_flag_sampled) != 0
}

// with_sampled returns a new TraceFlags with bit 0 set or cleared.
pub fn (f TraceFlags) with_sampled(sampled bool) TraceFlags {
	if sampled {
		return TraceFlags{
			bits: f.bits | trace_flag_sampled
		}
	}
	return TraceFlags{
		bits: f.bits & ~trace_flag_sampled
	}
}

// new_trace_context constructs a v00 TraceContext from validated IDs.
pub fn new_trace_context(trace_id TraceId, span_id SpanId, flags TraceFlags, remote bool) !TraceContext {
	if !trace_id.is_valid() || !span_id.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'invalid trace_id or span_id')
	}
	return TraceContext{
		ver:       0
		tid:       trace_id
		sid:       span_id
		fl:        flags
		is_remote: remote
		valid:     true
	}
}

// is_valid reports whether tc holds a valid trace context.
pub fn (tc TraceContext) is_valid() bool {
	return tc.valid && tc.tid.is_valid() && tc.sid.is_valid()
}

// version returns the W3C traceparent version byte.
pub fn (tc TraceContext) version() u8 {
	return tc.ver
}

// trace_id returns the TraceId of tc.
pub fn (tc TraceContext) trace_id() TraceId {
	return tc.tid
}

// span_id returns the SpanId of tc.
pub fn (tc TraceContext) span_id() SpanId {
	return tc.sid
}

// flags returns the TraceFlags of tc.
pub fn (tc TraceContext) flags() TraceFlags {
	return tc.fl
}

// is_sampled reports whether the sampled flag bit is set.
pub fn (tc TraceContext) is_sampled() bool {
	return tc.fl.is_sampled()
}

// remote reports whether tc was parsed or marked as remote.
pub fn (tc TraceContext) remote() bool {
	return tc.is_remote
}

// wire_equals compares wire-level fields (valid, version, trace_id, span_id, flags), ignoring remote.
pub fn (tc TraceContext) wire_equals(other TraceContext) bool {
	if !tc.is_valid() || !other.is_valid() {
		return false
	}
	return tc.ver == other.ver && tc.tid.equals(other.tid) && tc.sid.equals(other.sid)
		&& tc.fl.bits == other.fl.bits
}

// parse_traceparent strictly parses a W3C Trace Context Level 1 v00 traceparent header.
pub fn parse_traceparent(header string) !TraceContext {
	if header.len != traceparent_v00_len {
		return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent length')
	}
	if header[2] != `-` || header[35] != `-` || header[52] != `-` {
		return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent delimiters')
	}
	ver, ver_ok := parse_lower_hex_byte(header, 0)
	if !ver_ok {
		return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent version hex')
	}
	mut tid_bytes := [16]u8{}
	for i := 0; i < 16; i++ {
		b, ok := parse_lower_hex_byte(header, 3 + i * 2)
		if !ok {
			return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent trace_id hex')
		}
		tid_bytes[i] = b
	}
	mut sid_bytes := [8]u8{}
	for i := 0; i < 8; i++ {
		b, ok := parse_lower_hex_byte(header, 36 + i * 2)
		if !ok {
			return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent span_id hex')
		}
		sid_bytes[i] = b
	}
	fl_byte, fl_ok := parse_lower_hex_byte(header, 53)
	if !fl_ok {
		return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent flags hex')
	}
	if ver == 0xff {
		return errors.new_literal(err_invalid_traceparent, .invalid_input, 'invalid traceparent version ff')
	}
	if ver != 0x00 {
		return errors.new_literal(err_unsupported_version, .unsupported, 'unsupported traceparent version')
	}
	tid_hi := u64_from_be_16_hi(tid_bytes)
	tid_lo := u64_from_be_16_lo(tid_bytes)
	sid_val := u64_from_be_8(sid_bytes)
	if (tid_hi == 0 && tid_lo == 0) || sid_val == 0 {
		return errors.new_literal(err_invalid_traceparent, .invalid_input, 'all-zero trace_id or span_id')
	}
	return TraceContext{
		ver:       0
		tid:       TraceId{
			hi:    tid_hi
			lo:    tid_lo
			valid: true
		}
		sid:       SpanId{
			val:   sid_val
			valid: true
		}
		fl:        TraceFlags{
			bits: fl_byte
		}
		is_remote: true
		valid:     true
	}
}

// format_traceparent_into writes the canonical 55-byte v00 traceparent into buf.
pub fn format_traceparent_into(tc TraceContext, mut buf []u8) !int {
	if !tc.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized trace context')
	}
	if tc.ver != 0 {
		return errors.new_literal(err_unsupported_version, .unsupported, 'unsupported trace context version')
	}
	if buf.len < traceparent_v00_len {
		return errors.new_literal(err_buffer_too_small, .invalid_input, 'buffer too small for traceparent')
	}
	write_hex_byte(mut buf, 0, tc.ver)
	buf[2] = `-`
	for i := 0; i < 8; i++ {
		write_hex_byte(mut buf, 3 + i * 2, byte_of_u64_be(tc.tid.hi, i))
		write_hex_byte(mut buf, 19 + i * 2, byte_of_u64_be(tc.tid.lo, i))
	}
	buf[35] = `-`
	for i := 0; i < 8; i++ {
		write_hex_byte(mut buf, 36 + i * 2, byte_of_u64_be(tc.sid.val, i))
	}
	buf[52] = `-`
	write_hex_byte(mut buf, 53, tc.fl.bits)
	return traceparent_v00_len
}

// format_traceparent returns a newly allocated 55-byte canonical v00 traceparent string.
pub fn format_traceparent(tc TraceContext) !string {
	if !tc.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized trace context')
	}
	if tc.ver != 0 {
		return errors.new_literal(err_unsupported_version, .unsupported, 'unsupported trace context version')
	}
	mut buf := unsafe { malloc_noscan(traceparent_v00_len + 1) }
	if buf == unsafe { nil } {
		return errors.new_literal(err_limit_exceeded, .internal, 'allocation failed')
	}
	write_hex_byte_ptr(mut buf, 0, tc.ver)
	unsafe {
		buf[2] = `-`
	}
	for i := 0; i < 8; i++ {
		write_hex_byte_ptr(mut buf, 3 + i * 2, byte_of_u64_be(tc.tid.hi, i))
		write_hex_byte_ptr(mut buf, 19 + i * 2, byte_of_u64_be(tc.tid.lo, i))
	}
	unsafe {
		buf[35] = `-`
	}
	for i := 0; i < 8; i++ {
		write_hex_byte_ptr(mut buf, 36 + i * 2, byte_of_u64_be(tc.sid.val, i))
	}
	unsafe {
		buf[52] = `-`
	}
	write_hex_byte_ptr(mut buf, 53, tc.fl.bits)
	unsafe {
		buf[traceparent_v00_len] = 0
		return tos(buf, traceparent_v00_len)
	}
}

struct IdGenState {
mut:
	mtx   &sync.Mutex = unsafe { nil }
	state u64
	alive bool
}

// IdGenerator is a thread-safe, seeded SplitMix64 generator for non-zero TraceId and SpanId values.
// Single owner; call destroy() idempotently after all IdGeneratorRef consumers are destroyed.
pub struct IdGenerator {
mut:
	state &IdGenState = unsafe { nil }
}

// IdGeneratorRef is a borrowed handle to an IdGenerator's heap state.
// Remains valid across moving IdGenerator by value until IdGenerator.destroy().
pub struct IdGeneratorRef {
	state &IdGenState = unsafe { nil }
}

fn splitmix64_mix(x u64) u64 {
	mut z := x
	z = (z ^ (z >> 30)) * u64(0xbf58476d1ce4e5b9)
	z = (z ^ (z >> 27)) * u64(0x94d049bb133111eb)
	return z ^ (z >> 31)
}

fn next_trace_id_state(st &IdGenState) !TraceId {
	if st == unsafe { nil } || !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized id generator')
	}
	mut s := unsafe { &IdGenState(st) }
	s.mtx.lock()
	s.state += u64(0x9e3779b97f4a7c15)
	hi := splitmix64_mix(s.state)
	s.state += u64(0x9e3779b97f4a7c15)
	mut lo := splitmix64_mix(s.state)
	if hi == 0 && lo == 0 {
		s.state += u64(0x9e3779b97f4a7c15)
		lo = splitmix64_mix(s.state)
		if lo == 0 {
			lo = 1
		}
	}
	s.mtx.unlock()
	return TraceId{
		hi:    hi
		lo:    lo
		valid: true
	}
}

fn next_span_id_state(st &IdGenState) !SpanId {
	if st == unsafe { nil } || !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized id generator')
	}
	mut s := unsafe { &IdGenState(st) }
	s.mtx.lock()
	s.state += u64(0x9e3779b97f4a7c15)
	mut val := splitmix64_mix(s.state)
	if val == 0 {
		s.state += u64(0x9e3779b97f4a7c15)
		val = splitmix64_mix(s.state)
		if val == 0 {
			val = 1
		}
	}
	s.mtx.unlock()
	return SpanId{
		val:   val
		valid: true
	}
}

// new_id_generator constructs a deterministic seeded IdGenerator, rejecting seed == 0.
pub fn new_id_generator(seed u64) !IdGenerator {
	if seed == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'id generator seed must be non-zero')
	}
	st := &IdGenState{
		mtx:   sync.new_mutex()
		state: seed
		alive: true
	}
	return IdGenerator{
		state: st
	}
}

// ref returns an IdGeneratorRef bound to g's heap state.
pub fn (g IdGenerator) ref() !IdGeneratorRef {
	if g.state == unsafe { nil } || !g.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized id generator')
	}
	return IdGeneratorRef{
		state: g.state
	}
}

// next_trace_id generates the next non-zero TraceId.
pub fn (g IdGenerator) next_trace_id() !TraceId {
	return next_trace_id_state(g.state)
}

// next_span_id generates the next non-zero SpanId.
pub fn (g IdGenerator) next_span_id() !SpanId {
	return next_span_id_state(g.state)
}

// destroy releases g's heap resources idempotently.
pub fn (mut g IdGenerator) destroy() {
	if g.state == unsafe { nil } {
		return
	}
	mut st := g.state
	g.state = unsafe { nil }
	st.alive = false
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	unsafe { free(st) }
}

// is_valid reports whether r points to a live IdGenerator.
pub fn (r IdGeneratorRef) is_valid() bool {
	return r.state != unsafe { nil } && r.state.alive
}

// next_trace_id generates the next non-zero TraceId.
pub fn (r IdGeneratorRef) next_trace_id() !TraceId {
	return next_trace_id_state(r.state)
}

// next_span_id generates the next non-zero SpanId.
pub fn (r IdGeneratorRef) next_span_id() !SpanId {
	return next_span_id_state(r.state)
}

// is_valid_utf8 validates s as strict RFC 3629 UTF-8.
pub fn is_valid_utf8(s string) bool {
	if s == '' {
		return true
	}
	slen := s.len
	unsafe {
		p := s.str
		mut i := 0
		for i < slen {
			b0 := p[i]
			if b0 <= 0x7f {
				i++
				continue
			}
			if b0 >= 0xc2 && b0 <= 0xdf {
				if i + 1 >= slen {
					return false
				}
				b1 := p[i + 1]
				if b1 < 0x80 || b1 > 0xbf {
					return false
				}
				i += 2
				continue
			}
			if b0 >= 0xe0 && b0 <= 0xef {
				if slen - i <= 2 {
					return false
				}
				b1 := p[i + 1]
				b2 := p[i + 2]
				if b2 < 0x80 || b2 > 0xbf {
					return false
				}
				if b0 == 0xe0 {
					if b1 < 0xa0 || b1 > 0xbf {
						return false
					}
				} else if b0 == 0xed {
					if b1 < 0x80 || b1 > 0x9f {
						return false
					}
				} else {
					if b1 < 0x80 || b1 > 0xbf {
						return false
					}
				}
				i += 3
				continue
			}
			if b0 >= 0xf0 && b0 <= 0xf4 {
				if slen - i <= 3 {
					return false
				}
				b1 := p[i + 1]
				b2 := p[i + 2]
				b3 := p[i + 3]
				if b2 < 0x80 || b2 > 0xbf || b3 < 0x80 || b3 > 0xbf {
					return false
				}
				if b0 == 0xf0 {
					if b1 < 0x90 || b1 > 0xbf {
						return false
					}
				} else if b0 == 0xf4 {
					if b1 < 0x80 || b1 > 0x8f {
						return false
					}
				} else {
					if b1 < 0x80 || b1 > 0xbf {
						return false
					}
				}
				i += 4
				continue
			}
			return false
		}
	}
	return true
}

// truncate_utf8_len returns the largest byte prefix length <= max_bytes on a UTF-8 rune boundary.
pub fn truncate_utf8_len(s string, max_bytes int) int {
	if max_bytes <= 0 || s == '' {
		return 0
	}
	if s.len <= max_bytes && is_valid_utf8(s) {
		return s.len
	}
	mut i := 0
	for i < s.len && i < max_bytes {
		b0 := s[i]
		mut clen := 0
		if b0 <= 0x7f {
			clen = 1
		} else if b0 >= 0xc2 && b0 <= 0xdf {
			if i + 1 < s.len && s[i + 1] >= 0x80 && s[i + 1] <= 0xbf {
				clen = 2
			}
		} else if b0 >= 0xe0 && b0 <= 0xef {
			if s.len - i > 2 && s[i + 2] >= 0x80 && s[i + 2] <= 0xbf {
				b1 := s[i + 1]
				if (b0 == 0xe0 && b1 >= 0xa0 && b1 <= 0xbf)
					|| (b0 == 0xed && b1 >= 0x80 && b1 <= 0x9f)
					|| (b0 != 0xe0 && b0 != 0xed && b1 >= 0x80 && b1 <= 0xbf) {
					clen = 3
				}
			}
		} else if b0 >= 0xf0 && b0 <= 0xf4 {
			if s.len - i > 3 && s[i + 2] >= 0x80 && s[i + 2] <= 0xbf && s[i + 3] >= 0x80
				&& s[i + 3] <= 0xbf {
				b1 := s[i + 1]
				if (b0 == 0xf0 && b1 >= 0x90 && b1 <= 0xbf)
					|| (b0 == 0xf4 && b1 >= 0x80 && b1 <= 0x8f)
					|| (b0 != 0xf0 && b0 != 0xf4 && b1 >= 0x80 && b1 <= 0xbf) {
					clen = 4
				}
			}
		}
		if clen == 0 || i + clen > max_bytes {
			break
		}
		i += clen
	}
	return i
}

fn has_control_bytes(s string) bool {
	if s == '' {
		return false
	}
	slen := s.len
	unsafe {
		p := s.str
		for i := 0; i < slen; i++ {
			b := p[i]
			if b < 0x20 || b == 0x7f {
				return true
			}
		}
	}
	return false
}

const ac_flag_key = u8(1)
const ac_flag_sub = u8(2)
const ac_pattern_threshold = 8
const max_ac_dense_cells = i64(8_000_000)
const max_ac_nodes = 16_000_000

@[inline]
fn ascii_lower(b u8) u8 {
	if b >= `A` && b <= `Z` {
		return b + 32
	}
	return b
}

@[inline]
fn is_kv_ws(b u8) bool {
	return b == ` ` || b == `\t` || b == `\r` || b == `\n`
}

fn contains_ascii_ci(haystack string, needle string) bool {
	if needle == '' || needle.len > haystack.len {
		return false
	}
	nlen := needle.len
	limit := haystack.len - nlen
	unsafe {
		hp := haystack.str
		np := needle.str
		first := ascii_lower(np[0])
		for i := 0; i <= limit; i++ {
			if ascii_lower(hp[i]) == first {
				mut matched := true
				for j := 1; j < nlen; j++ {
					if ascii_lower(hp[i + j]) != ascii_lower(np[j]) {
						matched = false
						break
					}
				}
				if matched {
					return true
				}
			}
		}
	}
	return false
}

fn has_kv_pattern_linear(text string, pat string) bool {
	if pat == '' || pat.len >= text.len {
		return false
	}
	plen := pat.len
	tlen := text.len
	limit := tlen - plen - 1
	mut fail_ws_end := -1
	unsafe {
		tp := text.str
		pp := pat.str
		first := ascii_lower(pp[0])
		for i := 0; i <= limit; i++ {
			if ascii_lower(tp[i]) != first {
				continue
			}
			mut matched := true
			for j := 1; j < plen; j++ {
				if ascii_lower(tp[i + j]) != ascii_lower(pp[j]) {
					matched = false
					break
				}
			}
			if !matched {
				continue
			}
			mut pos := i + plen
			if pos < tlen && (tp[pos] == `"` || tp[pos] == `'`) {
				pos++
			}
			if pos < fail_ws_end {
				continue
			}
			for pos < tlen && is_kv_ws(tp[pos]) {
				pos++
			}
			if pos < tlen && (tp[pos] == `=` || tp[pos] == `:`) {
				return true
			}
			fail_ws_end = pos
		}
	}
	return false
}

// AcAutomaton is an immutable, flat-array alphabet-compressed Aho-Corasick
// automaton (zero fixed-size [N]T fields to avoid V 0.5.3 -gc none memdup).
struct AcAutomaton {
mut:
	byte_to_class []u8
	num_classes   int
	num_states    int
	dense         bool
	trans         []i32
	edge_start    []i32
	edge_cls      []u8
	edge_to       []i32
	fail          []i32
	out_flags     []u8
}

fn (mut ac AcAutomaton) destroy() {
	if ac.byte_to_class.cap > 0 {
		unsafe { ac.byte_to_class.free() }
	}
	if ac.trans.cap > 0 {
		unsafe { ac.trans.free() }
	}
	if ac.edge_start.cap > 0 {
		unsafe { ac.edge_start.free() }
	}
	if ac.edge_cls.cap > 0 {
		unsafe { ac.edge_cls.free() }
	}
	if ac.edge_to.cap > 0 {
		unsafe { ac.edge_to.free() }
	}
	if ac.fail.cap > 0 {
		unsafe { ac.fail.free() }
	}
	if ac.out_flags.cap > 0 {
		unsafe { ac.out_flags.free() }
	}
	ac = AcAutomaton{}
}

fn ac_csr_find(starts []i32, clss []u8, tos []i32, u i32, c u8) i32 {
	mut lo := int(starts[u])
	mut hi := int(starts[u + 1]) - 1
	for lo <= hi {
		mid := lo + ((hi - lo) >> 1)
		mc := clss[mid]
		if mc == c {
			return tos[mid]
		}
		if mc < c {
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return -1
}

fn ac_step_sparse(ac &AcAutomaton, state i32, cls u8) i32 {
	if cls == 0 {
		return 0
	}
	mut s := state
	for s != 0 {
		nxt := ac_csr_find(ac.edge_start, ac.edge_cls, ac.edge_to, s, cls)
		if nxt != -1 {
			return nxt
		}
		s = ac.fail[s]
	}
	nxt0 := ac_csr_find(ac.edge_start, ac.edge_cls, ac.edge_to, 0, cls)
	if nxt0 != -1 {
		return nxt0
	}
	return 0
}

fn ac_build_with_limit(keys []string, subs []string, dense_cell_limit i64) (AcAutomaton, bool) {
	mut max_nodes := 1
	for pat in keys {
		if pat.len > max_ac_nodes - max_nodes {
			return AcAutomaton{}, false
		}
		max_nodes += pat.len
	}
	for pat in subs {
		if pat.len > max_ac_nodes - max_nodes {
			return AcAutomaton{}, false
		}
		max_nodes += pat.len
	}

	mut byte_to_class := []u8{len: 256, init: 0}
	mut next_cls := 1
	for pass := 0; pass < 2; pass++ {
		pats := if pass == 0 { keys } else { subs }
		for pat in pats {
			for i := 0; i < pat.len; i++ {
				b := ascii_lower(pat[i])
				if byte_to_class[b] == 0 {
					byte_to_class[b] = u8(next_cls)
					if b >= `a` && b <= `z` {
						byte_to_class[b - 32] = u8(next_cls)
					}
					next_cls++
				}
			}
		}
	}
	num_classes := next_cls

	mut first_edge := []i32{len: max_nodes, init: -1}
	mut edge_next := []i32{cap: max_nodes}
	mut edge_cls := []u8{cap: max_nodes}
	mut edge_to := []i32{cap: max_nodes}
	mut out_flags := []u8{cap: max_nodes}
	out_flags << u8(0)
	mut num_states := 1
	defer {
		unsafe {
			first_edge.free()
			edge_next.free()
			edge_cls.free()
			edge_to.free()
		}
	}

	for pass := 0; pass < 2; pass++ {
		pats := if pass == 0 { keys } else { subs }
		flag := if pass == 0 { ac_flag_key } else { ac_flag_sub }
		for pat in pats {
			mut u := i32(0)
			for i := 0; i < pat.len; i++ {
				cls := byte_to_class[pat[i]]
				mut e := first_edge[u]
				mut found := i32(-1)
				for e != -1 {
					if edge_cls[e] == cls {
						found = edge_to[e]
						break
					}
					e = edge_next[e]
				}
				if found != -1 {
					u = found
				} else {
					v := i32(num_states)
					num_states++
					out_flags << u8(0)
					ei := i32(edge_to.len)
					edge_cls << cls
					edge_to << v
					edge_next << first_edge[u]
					first_edge[u] = ei
					u = v
				}
			}
			out_flags[u] |= flag
		}
	}

	mut queue := []i32{len: num_states, init: 0}
	defer {
		unsafe { queue.free() }
	}

	cells := i64(num_states) * i64(num_classes)
	if cells <= dense_cell_limit {
		mut trans := []i32{len: int(cells), init: 0}
		mut fail := []i32{len: num_states, init: 0}
		defer {
			unsafe { fail.free() }
		}
		mut qh := 0
		mut qt := 0
		mut re := first_edge[0]
		for re != -1 {
			v := edge_to[re]
			c := int(edge_cls[re])
			trans[c] = v
			fail[v] = 0
			queue[qt] = v
			qt++
			re = edge_next[re]
		}
		for qh < qt {
			u := queue[qh]
			qh++
			fu := fail[u]
			u_base := int(u) * num_classes
			f_base := int(fu) * num_classes
			for c := 1; c < num_classes; c++ {
				trans[u_base + c] = trans[f_base + c]
			}
			mut e := first_edge[u]
			for e != -1 {
				v := edge_to[e]
				c := int(edge_cls[e])
				trans[u_base + c] = v
				fv := trans[f_base + c]
				fail[v] = fv
				out_flags[v] |= out_flags[fv]
				queue[qt] = v
				qt++
				e = edge_next[e]
			}
		}
		return AcAutomaton{
			byte_to_class: byte_to_class
			num_classes:   num_classes
			num_states:    num_states
			dense:         true
			trans:         trans
			out_flags:     out_flags
		}, true
	}

	mut csr_start := []i32{len: num_states + 1, init: 0}
	mut total_edges := 0
	for u := 0; u < num_states; u++ {
		csr_start[u] = i32(total_edges)
		mut e := first_edge[u]
		for e != -1 {
			total_edges++
			e = edge_next[e]
		}
	}
	csr_start[num_states] = i32(total_edges)
	mut csr_cls := if total_edges > 0 { []u8{len: total_edges, init: 0} } else { []u8{} }
	mut csr_to := if total_edges > 0 { []i32{len: total_edges, init: 0} } else { []i32{} }
	for u := 0; u < num_states; u++ {
		mut pos := int(csr_start[u])
		mut e := first_edge[u]
		for e != -1 {
			csr_cls[pos] = edge_cls[e]
			csr_to[pos] = edge_to[e]
			pos++
			e = edge_next[e]
		}
		start := int(csr_start[u])
		end := int(csr_start[u + 1])
		for i := start + 1; i < end; i++ {
			kc := csr_cls[i]
			kt := csr_to[i]
			mut j := i - 1
			for j >= start && csr_cls[j] > kc {
				csr_cls[j + 1] = csr_cls[j]
				csr_to[j + 1] = csr_to[j]
				j--
			}
			csr_cls[j + 1] = kc
			csr_to[j + 1] = kt
		}
	}
	mut fail := []i32{len: num_states, init: 0}
	mut qh := 0
	mut qt := 0
	for i := int(csr_start[0]); i < int(csr_start[1]); i++ {
		v := csr_to[i]
		fail[v] = 0
		queue[qt] = v
		qt++
	}
	for qh < qt {
		u := queue[qh]
		qh++
		for i := int(csr_start[u]); i < int(csr_start[u + 1]); i++ {
			c := csr_cls[i]
			v := csr_to[i]
			mut f := fail[u]
			for f != 0 {
				nxt := ac_csr_find(csr_start, csr_cls, csr_to, f, c)
				if nxt != -1 {
					f = nxt
					break
				}
				f = fail[f]
			}
			if f == 0 {
				nxt0 := ac_csr_find(csr_start, csr_cls, csr_to, 0, c)
				if nxt0 != -1 {
					f = nxt0
				}
			}
			fail[v] = f
			out_flags[v] |= out_flags[f]
			queue[qt] = v
			qt++
		}
	}
	return AcAutomaton{
		byte_to_class: byte_to_class
		num_classes:   num_classes
		num_states:    num_states
		dense:         false
		edge_start:    csr_start
		edge_cls:      csr_cls
		edge_to:       csr_to
		fail:          fail
		out_flags:     out_flags
	}, true
}

fn ac_is_sensitive_key(ac &AcAutomaton, key string) bool {
	if key == '' || ac.num_states <= 0 || ac.byte_to_class.len < 256
		|| ac.out_flags.len < ac.num_states {
		return false
	}
	mut state := i32(0)
	if ac.dense {
		stride := ac.num_classes
		if stride <= 0 || ac.trans.len < ac.num_states * stride {
			return false
		}
		unsafe {
			kptr := key.str
			b2c := &u8(ac.byte_to_class.data)
			trans := &i32(ac.trans.data)
			flags := &u8(ac.out_flags.data)
			klen := key.len
			for i := 0; i < klen; i++ {
				cls := b2c[kptr[i]]
				state = trans[int(state) * stride + int(cls)]
				if (flags[state] & ac_flag_key) != 0 {
					return true
				}
			}
		}
		return false
	}
	for i := 0; i < key.len; i++ {
		cls := ac.byte_to_class[key[i]]
		state = ac_step_sparse(ac, state, cls)
		if (ac.out_flags[state] & ac_flag_key) != 0 {
			return true
		}
	}
	return false
}

fn ac_is_sensitive_text(ac &AcAutomaton, text string) bool {
	if text == '' || ac.num_states <= 0 || ac.byte_to_class.len < 256
		|| ac.out_flags.len < ac.num_states {
		return false
	}
	mut state := i32(0)
	mut pending := u8(0)
	if ac.dense {
		stride := ac.num_classes
		if stride <= 0 || ac.trans.len < ac.num_states * stride {
			return false
		}
		unsafe {
			tptr := text.str
			b2c := &u8(ac.byte_to_class.data)
			trans := &i32(ac.trans.data)
			flags := &u8(ac.out_flags.data)
			tlen := text.len
			for i := 0; i < tlen; i++ {
				b := tptr[i]
				if pending != 0 {
					if b == `=` || b == `:` {
						return true
					} else if b == `"` || b == `'` {
						pending = if pending == 1 { u8(2) } else { u8(0) }
					} else if is_kv_ws(b) {
						pending = 2
					} else {
						pending = 0
					}
				}
				cls := b2c[b]
				state = trans[int(state) * stride + int(cls)]
				fl := flags[state]
				if (fl & ac_flag_sub) != 0 {
					return true
				}
				if (fl & ac_flag_key) != 0 {
					pending = 1
				}
			}
		}
		return false
	}
	for i := 0; i < text.len; i++ {
		b := text[i]
		if pending != 0 {
			if b == `=` || b == `:` {
				return true
			} else if b == `"` || b == `'` {
				pending = if pending == 1 { u8(2) } else { u8(0) }
			} else if is_kv_ws(b) {
				pending = 2
			} else {
				pending = 0
			}
		}
		cls := ac.byte_to_class[b]
		state = ac_step_sparse(ac, state, cls)
		fl := ac.out_flags[state]
		if (fl & ac_flag_sub) != 0 {
			return true
		}
		if (fl & ac_flag_key) != 0 {
			pending = 1
		}
	}
	return false
}

// AttrView is a non-owning read-only view of an attribute.
pub struct AttrView {
pub:
	key       string
	kind      AttrKind
	str_val   string
	int_val   i64
	uint_val  u64
	float_val f64
	bool_val  bool
}

// attr_str constructs a string AttrView.
pub fn attr_str(key string, val string) AttrView {
	return AttrView{
		key:     key
		kind:    .str_val
		str_val: val
	}
}

// attr_int constructs an i64 AttrView.
pub fn attr_int(key string, val i64) AttrView {
	return AttrView{
		key:     key
		kind:    .int_val
		int_val: val
	}
}

// attr_uint constructs a u64 AttrView.
pub fn attr_uint(key string, val u64) AttrView {
	return AttrView{
		key:      key
		kind:     .uint_val
		uint_val: val
	}
}

// attr_float constructs an f64 AttrView.
pub fn attr_float(key string, val f64) AttrView {
	return AttrView{
		key:       key
		kind:      .float_val
		float_val: val
	}
}

// attr_bool constructs a bool AttrView.
pub fn attr_bool(key string, val bool) AttrView {
	return AttrView{
		key:      key
		kind:     .bool_val
		bool_val: val
	}
}

// attr_redacted constructs a redacted AttrView with zeroed payload slots.
pub fn attr_redacted(key string) AttrView {
	return AttrView{
		key:  key
		kind: .redacted
	}
}

// attr_from_error_field bridges a base.errors.FieldView into an AttrView.
pub fn attr_from_error_field(fv errors.FieldView) AttrView {
	if fv.redacted {
		return attr_redacted(fv.key)
	}
	return attr_str(fv.key, fv.value)
}

// is_redacted reports whether av has kind == .redacted.
pub fn (av AttrView) is_redacted() bool {
	return av.kind == .redacted
}

// Attr is a single-owner sanitized attribute. Call destroy() under -gc none.
pub struct Attr {
mut:
	k    string
	kind AttrKind
	s    string
	i    i64
	u    u64
	f    f64
	b    bool
}

// view returns a non-owning AttrView borrowing a's strings.
pub fn (a Attr) view() AttrView {
	return AttrView{
		key:       a.k
		kind:      a.kind
		str_val:   a.s
		int_val:   a.i
		uint_val:  a.u
		float_val: a.f
		bool_val:  a.b
	}
}

// key returns a borrowed view of a's key.
pub fn (a Attr) key() string {
	return a.k
}

// kind returns a's AttrKind.
pub fn (a Attr) kind() AttrKind {
	return a.kind
}

// is_redacted reports whether a is redacted.
pub fn (a Attr) is_redacted() bool {
	return a.kind == .redacted
}

// clone returns an independent owned copy of a.
pub fn (a Attr) clone() Attr {
	return Attr{
		k:    a.k.clone()
		kind: a.kind
		s:    a.s.clone()
		i:    a.i
		u:    a.u
		f:    a.f
		b:    a.b
	}
}

// destroy releases a's owned strings idempotently.
pub fn (mut a Attr) destroy() {
	if a.k.len > 0 {
		unsafe { a.k.free() }
	}
	if a.s.len > 0 {
		unsafe { a.s.free() }
	}
	a.k = ''
	a.s = ''
	a.kind = .unset
	a.i = 0
	a.u = 0
	a.f = 0.0
	a.b = false
}

// destroy_attrs destroys every Attr in attrs and frees the slice backing array.
pub fn destroy_attrs(mut attrs []Attr) {
	for i := 0; i < attrs.len; i++ {
		attrs[i].destroy()
	}
	if attrs.cap > 0 {
		unsafe { attrs.free() }
	}
	attrs = []Attr{}
}

// RedactionConfig configures a fail-closed Redactor.
pub struct RedactionConfig {
pub:
	policy                     errors.RedactionPolicy
	sensitive_value_substrings []string
	max_key_bytes              int
	max_value_bytes            int
	max_input_bytes            int
	value_overflow             OverflowAction
}

struct RedactorState {
mut:
	sensitive_keys             []string
	sensitive_value_substrings []string
	replacement                string
	max_key_bytes              int
	max_value_bytes            int
	max_input_bytes            int
	value_overflow             OverflowAction
	ac                         AcAutomaton
	has_ac                     bool
	alive                      bool
}

// Redactor performs policy-driven fail-closed attribute and text sanitization.
// Immutable after construction; single owner; call destroy() idempotently after all consumers.
pub struct Redactor {
mut:
	state &RedactorState = unsafe { nil }
}

// RedactorRef is a borrowed handle to a Redactor's heap state.
// Remains valid across moving Redactor by value until Redactor.destroy().
pub struct RedactorRef {
	state &RedactorState = unsafe { nil }
}

// new_redactor constructs a validated Redactor with cloned immutable policy state.
pub fn new_redactor(cfg RedactionConfig) !Redactor {
	cfg.policy.validate() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid redaction policy')
	}
	if !is_valid_utf8(cfg.policy.replacement) || has_control_bytes(cfg.policy.replacement) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid redaction replacement')
	}
	if cfg.max_key_bytes < 1 || cfg.max_value_bytes < 1
		|| cfg.max_value_bytes < cfg.policy.replacement.len
		|| cfg.max_input_bytes < cfg.max_value_bytes || cfg.value_overflow == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid redaction bounds or overflow action')
	}
	for pat in cfg.policy.sensitive_keys {
		if pat.len == 0 || !is_valid_utf8(pat) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensitive key pattern')
		}
	}
	for sub in cfg.sensitive_value_substrings {
		if sub.len == 0 || !is_valid_utf8(sub) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sensitive value substring')
		}
		if contains_ascii_ci(cfg.policy.replacement, sub) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'redaction replacement matches sensitive value substring')
		}
	}
	for pat in cfg.policy.sensitive_keys {
		if has_kv_pattern_linear(cfg.policy.replacement, pat) {
			return errors.new_literal(err_invalid_config, .invalid_input, 'redaction replacement matches sensitive key pattern')
		}
	}
	mut keys := []string{cap: cfg.policy.sensitive_keys.len}
	for pat in cfg.policy.sensitive_keys {
		if pat != '' {
			keys << pat.clone()
		}
	}
	mut subs := []string{cap: cfg.sensitive_value_substrings.len}
	for sub in cfg.sensitive_value_substrings {
		if sub != '' {
			subs << sub.clone()
		}
	}
	mut ac := AcAutomaton{}
	mut has_ac := false
	if keys.len + subs.len >= ac_pattern_threshold {
		ac, has_ac = ac_build_with_limit(keys, subs, max_ac_dense_cells)
	}
	st := &RedactorState{
		sensitive_keys:             keys
		sensitive_value_substrings: subs
		replacement:                cfg.policy.replacement.clone()
		max_key_bytes:              cfg.max_key_bytes
		max_value_bytes:            cfg.max_value_bytes
		max_input_bytes:            cfg.max_input_bytes
		value_overflow:             cfg.value_overflow
		ac:                         ac
		has_ac:                     has_ac
		alive:                      true
	}
	return Redactor{
		state: st
	}
}

fn is_sensitive_key_state(st &RedactorState, key string) bool {
	if st == unsafe { nil } || !st.alive {
		return false
	}
	if st.has_ac {
		return ac_is_sensitive_key(&st.ac, key)
	}
	for pat in st.sensitive_keys {
		if contains_ascii_ci(key, pat) {
			return true
		}
	}
	return false
}

fn is_sensitive_text_state(st &RedactorState, text string) bool {
	if st == unsafe { nil } || !st.alive {
		return false
	}
	if st.has_ac {
		return ac_is_sensitive_text(&st.ac, text)
	}
	for sub in st.sensitive_value_substrings {
		if contains_ascii_ci(text, sub) {
			return true
		}
	}
	for pat in st.sensitive_keys {
		if has_kv_pattern_linear(text, pat) {
			return true
		}
	}
	return false
}

fn sanitize_text_state(st &RedactorState, text string, max_bytes int, overflow OverflowAction) !(string, bool) {
	if st == unsafe { nil } || !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized redactor')
	}
	if max_bytes < 1 || overflow == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid sanitize_text bounds or overflow')
	}
	if text.len > st.max_input_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'input exceeds max_input_bytes')
	}
	if !is_valid_utf8(text) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid utf8 in text')
	}
	if is_sensitive_text_state(st, text) {
		if max_bytes < st.replacement.len {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'max_bytes smaller than replacement')
		}
		return st.replacement.clone(), true
	}
	if text.len <= max_bytes {
		return text.clone(), false
	}
	if overflow == .reject {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'text exceeds max_bytes')
	}
	tlen := truncate_utf8_len(text, max_bytes)
	return alloc_string_from_bytes(text, tlen), false
}

fn sanitize_attr_state(st &RedactorState, av AttrView) !Attr {
	if st == unsafe { nil } || !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized redactor')
	}
	if av.key.len == 0 || has_control_bytes(av.key) || !is_valid_utf8(av.key) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid attribute key')
	}
	if av.key.len > st.max_key_bytes {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'attribute key exceeds max_key_bytes')
	}
	if av.kind == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'unset attribute kind')
	}
	if is_sensitive_text_state(st, av.key) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'attribute key contains sensitive value pattern')
	}
	if av.kind == .redacted || is_sensitive_key_state(st, av.key) {
		return Attr{
			k:    av.key.clone()
			kind: .redacted
			s:    st.replacement.clone()
		}
	}
	return match av.kind {
		.str_val {
			sanitized, was_redacted := sanitize_text_state(st, av.str_val, st.max_value_bytes,
				st.value_overflow)!
			if was_redacted {
				Attr{
					k:    av.key.clone()
					kind: .redacted
					s:    sanitized
				}
			} else {
				Attr{
					k:    av.key.clone()
					kind: .str_val
					s:    sanitized
				}
			}
		}
		.int_val {
			Attr{
				k:    av.key.clone()
				kind: .int_val
				i:    av.int_val
			}
		}
		.uint_val {
			Attr{
				k:    av.key.clone()
				kind: .uint_val
				u:    av.uint_val
			}
		}
		.float_val {
			if math.is_nan(av.float_val) || math.is_inf(av.float_val, 0) {
				return errors.new_literal(err_nan_or_inf, .invalid_input, 'nan or inf float attribute')
			}
			Attr{
				k:    av.key.clone()
				kind: .float_val
				f:    av.float_val
			}
		}
		.bool_val {
			Attr{
				k:    av.key.clone()
				kind: .bool_val
				b:    av.bool_val
			}
		}
		.unset, .redacted {
			errors.new_literal(err_invalid_input, .invalid_input, 'unreachable attr kind')
		}
	}
}

// ref returns a RedactorRef bound to r's heap state.
pub fn (r Redactor) ref() !RedactorRef {
	if r.state == unsafe { nil } || !r.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized redactor')
	}
	return RedactorRef{
		state: r.state
	}
}

// is_valid reports whether r is initialized.
pub fn (r Redactor) is_valid() bool {
	return r.state != unsafe { nil } && r.state.alive
}

// replacement returns a borrowed view of the configured redaction replacement string.
pub fn (r Redactor) replacement() string {
	if r.state == unsafe { nil } || !r.state.alive {
		return ''
	}
	return r.state.replacement
}

// max_key_bytes returns the configured maximum key byte length.
pub fn (r Redactor) max_key_bytes() int {
	if r.state == unsafe { nil } || !r.state.alive {
		return 0
	}
	return r.state.max_key_bytes
}

// max_value_bytes returns the configured maximum value byte length.
pub fn (r Redactor) max_value_bytes() int {
	if r.state == unsafe { nil } || !r.state.alive {
		return 0
	}
	return r.state.max_value_bytes
}

// max_input_bytes returns the configured maximum input byte length.
pub fn (r Redactor) max_input_bytes() int {
	if r.state == unsafe { nil } || !r.state.alive {
		return 0
	}
	return r.state.max_input_bytes
}

// is_sensitive_key reports whether key matches any configured sensitive key pattern.
pub fn (r Redactor) is_sensitive_key(key string) bool {
	return is_sensitive_key_state(r.state, key)
}

// is_sensitive_text reports whether text matches any sensitive value substring or key=value pattern.
pub fn (r Redactor) is_sensitive_text(text string) bool {
	return is_sensitive_text_state(r.state, text)
}

// sanitize_attr validates and redacts/truncates av into an owned Attr.
pub fn (r Redactor) sanitize_attr(av AttrView) !Attr {
	return sanitize_attr_state(r.state, av)
}

// sanitize_text validates and redacts/truncates text, returning (owned_string, was_redacted).
pub fn (r Redactor) sanitize_text(text string, max_bytes int, overflow OverflowAction) !(string, bool) {
	return sanitize_text_state(r.state, text, max_bytes, overflow)
}

// destroy releases r's heap resources idempotently.
pub fn (mut r Redactor) destroy() {
	if r.state == unsafe { nil } {
		return
	}
	mut st := r.state
	r.state = unsafe { nil }
	st.alive = false
	if st.has_ac {
		st.ac.destroy()
		st.has_ac = false
	}
	if st.sensitive_keys.cap > 0 {
		unsafe { st.sensitive_keys.free() }
	}
	if st.sensitive_value_substrings.cap > 0 {
		unsafe { st.sensitive_value_substrings.free() }
	}
	if st.replacement.len > 0 {
		unsafe { st.replacement.free() }
	}
	unsafe { free(st) }
}

// is_valid reports whether r points to a live Redactor.
pub fn (r RedactorRef) is_valid() bool {
	return r.state != unsafe { nil } && r.state.alive
}

// replacement returns a borrowed view of the configured redaction replacement string.
pub fn (r RedactorRef) replacement() string {
	if r.state == unsafe { nil } || !r.state.alive {
		return ''
	}
	return r.state.replacement
}

// max_key_bytes returns the configured maximum key byte length.
pub fn (r RedactorRef) max_key_bytes() int {
	if r.state == unsafe { nil } || !r.state.alive {
		return 0
	}
	return r.state.max_key_bytes
}

// max_value_bytes returns the configured maximum value byte length.
pub fn (r RedactorRef) max_value_bytes() int {
	if r.state == unsafe { nil } || !r.state.alive {
		return 0
	}
	return r.state.max_value_bytes
}

// max_input_bytes returns the configured maximum input byte length.
pub fn (r RedactorRef) max_input_bytes() int {
	if r.state == unsafe { nil } || !r.state.alive {
		return 0
	}
	return r.state.max_input_bytes
}

// is_sensitive_key reports whether key matches any configured sensitive key pattern.
pub fn (r RedactorRef) is_sensitive_key(key string) bool {
	return is_sensitive_key_state(r.state, key)
}

// is_sensitive_text reports whether text matches any sensitive value substring or key=value pattern.
pub fn (r RedactorRef) is_sensitive_text(text string) bool {
	return is_sensitive_text_state(r.state, text)
}

// sanitize_attr validates and redacts/truncates av into an owned Attr.
pub fn (r RedactorRef) sanitize_attr(av AttrView) !Attr {
	return sanitize_attr_state(r.state, av)
}

// sanitize_text validates and redacts/truncates text, returning (owned_string, was_redacted).
pub fn (r RedactorRef) sanitize_text(text string, max_bytes int, overflow OverflowAction) !(string, bool) {
	return sanitize_text_state(r.state, text, max_bytes, overflow)
}
