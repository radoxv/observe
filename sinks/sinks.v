// Module sinks provides zero-network, thread-safe, bounded sinks and neutral
// deterministic exporters for observe.logs, observe.traces, and observe.meters.
module sinks

import base.clock as bclock
import base.errors
import math
import observe
import observe.logs
import observe.meters
import observe.traces
import sync
import sync.stdatomic

pub const err_invalid_config = 40401
pub const err_uninitialized = 40402
pub const err_closed = 40403
pub const err_sink_full = 40404
pub const err_line_too_long = 40405
pub const err_short_write = 40406
pub const err_writer_failed = 40407
pub const err_fanout_partial = 40409
pub const err_invalid_input = 40410
pub const err_buffer_too_small = 40411

const min_writer_line_bytes = 64

pub enum FullPolicy {
	unset
	reject
	drop_newest
	drop_oldest
}

pub enum FanoutErrorPolicy {
	unset
	fail_fast
	best_effort
}

pub struct SinkStats {
pub:
	logs_written      u64
	logs_dropped      u64
	logs_overwritten  u64
	spans_written     u64
	spans_dropped     u64
	spans_overwritten u64
	write_errors      u64
}

pub type ByteWriteFn = fn (voidptr, []u8) !int

pub type ByteFlushFn = fn (voidptr) !

// ByteWriterRef is a zero-allocation borrowed byte-stream writer reference.
pub struct ByteWriterRef {
	write_fn  ByteWriteFn = unsafe { nil }
	flush_fn  ByteFlushFn = unsafe { nil }
	user_data voidptr
}

// new_byte_writer_ref constructs a validated ByteWriterRef, rejecting nil write_fn.
pub fn new_byte_writer_ref(write_fn ByteWriteFn, flush_fn ByteFlushFn, user_data voidptr) !ByteWriterRef {
	if write_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_config, .invalid_input, 'nil byte write callback')
	}
	return ByteWriterRef{
		write_fn:  write_fn
		flush_fn:  flush_fn
		user_data: user_data
	}
}

// is_valid reports whether w holds a non-nil write callback.
pub fn (w ByteWriterRef) is_valid() bool {
	return w.write_fn != unsafe { nil }
}

// write writes buf to the underlying byte writer.
pub fn (w ByteWriterRef) write(buf []u8) !int {
	if !w.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized byte writer ref')
	}
	return w.write_fn(w.user_data, buf)
}

// flush flushes the underlying byte writer if a flush callback was configured.
pub fn (w ByteWriterRef) flush() ! {
	if !w.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized byte writer ref')
	}
	if w.flush_fn != unsafe { nil } {
		return w.flush_fn(w.user_data)
	}
}

struct BufferWriterState {
mut:
	mtx       &sync.Mutex = unsafe { nil }
	alive     bool
	max_bytes int
	data      []u8
}

// BufferWriter is a thread-safe, bounded in-memory byte writer compatible with io.Writer.
pub struct BufferWriter {
mut:
	state &BufferWriterState = unsafe { nil }
}

// new_buffer_writer constructs a bounded BufferWriter with capacity max_bytes >= 1.
pub fn new_buffer_writer(max_bytes int) !BufferWriter {
	if max_bytes < 1 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'buffer writer max_bytes must be >= 1')
	}
	st := &BufferWriterState{
		mtx:       sync.new_mutex()
		alive:     true
		max_bytes: max_bytes
		data:      []u8{cap: max_bytes}
	}
	return BufferWriter{
		state: st
	}
}

fn write_buffer_state(mut st BufferWriterState, buf []u8) !int {
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'buffer writer is destroyed')
	}
	if buf.len > st.max_bytes - st.data.len {
		return errors.new_literal(err_sink_full, .limit_exceeded, 'buffer writer capacity exceeded')
	}
	for i := 0; i < buf.len; i++ {
		st.data << buf[i]
	}
	return buf.len
}

// write appends buf atomically if capacity permits, implementing io.Writer.
pub fn (mut b BufferWriter) write(buf []u8) !int {
	if b.state == unsafe { nil } || !b.state.alive || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized buffer writer')
	}
	return write_buffer_state(mut b.state, buf)
}

fn buffer_writer_write_cb(data voidptr, buf []u8) !int {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'nil buffer writer state')
	}
	mut st := unsafe { &BufferWriterState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed buffer writer')
	}
	return write_buffer_state(mut st, buf)
}

fn buffer_writer_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'nil buffer writer state')
	}
	st := unsafe { &BufferWriterState(data) }
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed buffer writer')
	}
}

// byte_writer_ref returns a ByteWriterRef bound to b's heap state.
pub fn (b BufferWriter) byte_writer_ref() !ByteWriterRef {
	if b.state == unsafe { nil } || !b.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized buffer writer')
	}
	return new_byte_writer_ref(buffer_writer_write_cb, buffer_writer_flush_cb, voidptr(b.state))
}

// len returns the current byte length stored in b.
pub fn (b BufferWriter) len() int {
	if b.state == unsafe { nil } || !b.state.alive || b.state.mtx == unsafe { nil } {
		return 0
	}
	mut st := unsafe { &BufferWriterState(b.state) }
	st.mtx.lock()
	n := st.data.len
	st.mtx.unlock()
	return n
}

// cap returns the configured byte capacity of b.
pub fn (b BufferWriter) cap() int {
	if b.state == unsafe { nil } || !b.state.alive {
		return 0
	}
	return b.state.max_bytes
}

fn alloc_owned_string(bytes []u8) string {
	if bytes.len == 0 {
		return ''
	}
	mut ptr := unsafe { malloc_noscan(bytes.len + 1) }
	if ptr == unsafe { nil } {
		return ''
	}
	for i := 0; i < bytes.len; i++ {
		unsafe {
			ptr[i] = bytes[i]
		}
	}
	unsafe {
		ptr[bytes.len] = 0
		return tos(ptr, bytes.len)
	}
}

// bytes_copy returns an owned string snapshot of b's bytes under mutex.
pub fn (b BufferWriter) bytes_copy() !string {
	if b.state == unsafe { nil } || !b.state.alive || b.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized buffer writer')
	}
	mut st := unsafe { &BufferWriterState(b.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed buffer writer')
	}
	return alloc_owned_string(st.data)
}

// clear resets b's stored byte length to 0 while keeping its backing capacity.
pub fn (b BufferWriter) clear() {
	if b.state == unsafe { nil } || !b.state.alive || b.state.mtx == unsafe { nil } {
		return
	}
	mut st := unsafe { &BufferWriterState(b.state) }
	st.mtx.lock()
	unsafe {
		st.data.len = 0
	}
	st.mtx.unlock()
}

// destroy releases b's heap resources idempotently.
pub fn (mut b BufferWriter) destroy() {
	if b.state == unsafe { nil } {
		return
	}
	mut st := b.state
	b.state = unsafe { nil }
	st.alive = false
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	if st.data.cap > 0 {
		unsafe { st.data.free() }
	}
	st.data = []u8{}
	unsafe { free(st) }
}

struct NullSinkState {
mut:
	alive         u64
	closed        u64
	logs_written  u64
	spans_written u64
}

// NullSink is a zero-retention counting sink.
pub struct NullSink {
mut:
	state &NullSinkState = unsafe { nil }
}

// new_null_sink constructs a thread-safe NullSink.
pub fn new_null_sink() NullSink {
	return NullSink{
		state: &NullSinkState{
			alive: 1
		}
	}
}

fn null_log_write_cb(data voidptr, _ logs.LogRecordView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized null sink')
	}
	mut st := unsafe { &NullSinkState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed null sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'null sink is closed')
	}
	stdatomic.add_u64(&st.logs_written, 1)
}

fn null_log_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized null sink')
	}
	st := unsafe { &NullSinkState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed null sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'null sink is closed')
	}
}

fn null_span_write_cb(data voidptr, _ traces.SpanView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized null sink')
	}
	mut st := unsafe { &NullSinkState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed null sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'null sink is closed')
	}
	stdatomic.add_u64(&st.spans_written, 1)
}

fn null_span_flush_cb(data voidptr) ! {
	null_log_flush_cb(data)!
}

// log_sink_ref returns a LogSinkRef bound to s.
pub fn (s NullSink) log_sink_ref() !logs.LogSinkRef {
	if s.state == unsafe { nil } || stdatomic.load_u64(&s.state.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized null sink')
	}
	return logs.new_log_sink_ref(null_log_write_cb, null_log_flush_cb, voidptr(s.state))
}

// span_sink_ref returns a SpanSinkRef bound to s.
pub fn (s NullSink) span_sink_ref() !traces.SpanSinkRef {
	if s.state == unsafe { nil } || stdatomic.load_u64(&s.state.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized null sink')
	}
	return traces.new_span_sink_ref(null_span_write_cb, null_span_flush_cb, voidptr(s.state))
}

// stats returns an atomic snapshot of NullSink counters.
pub fn (s NullSink) stats() SinkStats {
	if s.state == unsafe { nil } || stdatomic.load_u64(&s.state.alive) == 0 {
		return SinkStats{}
	}
	return SinkStats{
		logs_written:  stdatomic.load_u64(&s.state.logs_written)
		spans_written: stdatomic.load_u64(&s.state.spans_written)
	}
}

// is_closed reports whether s is closed or uninitialized.
pub fn (s NullSink) is_closed() bool {
	if s.state == unsafe { nil } || stdatomic.load_u64(&s.state.alive) == 0 {
		return true
	}
	return stdatomic.load_u64(&s.state.closed) != 0
}

// close monotonically closes s (idempotent).
pub fn (mut s NullSink) close() {
	if s.state == unsafe { nil } || stdatomic.load_u64(&s.state.alive) == 0 {
		return
	}
	stdatomic.store_u64(&s.state.closed, 1)
}

// destroy frees s's heap state idempotently.
pub fn (mut s NullSink) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	s.state = unsafe { nil }
	stdatomic.store_u64(&st.alive, 0)
	unsafe { free(st) }
}

pub struct MemorySinkConfig {
pub:
	log_capacity  int // >= 0 (log_capacity + span_capacity >= 1)
	span_capacity int // >= 0
	full_policy   FullPolicy
}

struct MemorySinkState {
mut:
	mtx               &sync.Mutex = unsafe { nil }
	alive             bool
	closed            bool
	cfg               MemorySinkConfig
	logs              []logs.LogRecord
	spans             []traces.SpanData
	logs_written      u64
	logs_dropped      u64
	logs_overwritten  u64
	spans_written     u64
	spans_dropped     u64
	spans_overwritten u64
}

// MemorySink is a bounded in-memory capture sink with explicit FullPolicy.
pub struct MemorySink {
mut:
	state &MemorySinkState = unsafe { nil }
}

// new_memory_sink constructs a validated MemorySink.
pub fn new_memory_sink(cfg MemorySinkConfig) !MemorySink {
	if cfg.log_capacity < 0 || cfg.span_capacity < 0
		|| cfg.log_capacity + cfg.span_capacity < 1 || cfg.full_policy == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid memory sink config')
	}
	st := &MemorySinkState{
		mtx:    sync.new_mutex()
		alive:  true
		closed: false
		cfg:    cfg
		logs:   []logs.LogRecord{cap: cfg.log_capacity}
		spans:  []traces.SpanData{cap: cfg.span_capacity}
	}
	return MemorySink{
		state: st
	}
}

fn mem_log_write_cb(data voidptr, rec logs.LogRecordView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized memory sink')
	}
	mut st := unsafe { &MemorySinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed memory sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed memory sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'memory sink is closed')
	}
	if st.logs.len < st.cfg.log_capacity {
		st.logs << logs.record_from_view(rec)
		st.logs_written++
		return
	}
	match st.cfg.full_policy {
		.reject {
			st.logs_dropped++
			return errors.new_literal(err_sink_full, .limit_exceeded, 'memory sink log buffer full')
		}
		.drop_newest {
			st.logs_dropped++
			return
		}
		.drop_oldest {
			if st.logs.len > 0 {
				st.logs[0].destroy()
				for i := 0; i + 1 < st.logs.len; i++ {
					st.logs[i] = st.logs[i + 1]
				}
				st.logs[st.logs.len - 1] = logs.record_from_view(rec)
				st.logs_overwritten++
				st.logs_written++
			}
			return
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset full policy')
		}
	}
}

fn mem_log_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized memory sink')
	}
	mut st := unsafe { &MemorySinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed memory sink')
	}
	st.mtx.lock()
	closed := st.closed
	alive := st.alive
	st.mtx.unlock()
	if !alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed memory sink')
	}
	if closed {
		return errors.new_literal(err_closed, .closed, 'memory sink is closed')
	}
}

fn mem_span_write_cb(data voidptr, span traces.SpanView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized memory sink')
	}
	mut st := unsafe { &MemorySinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed memory sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed memory sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'memory sink is closed')
	}
	if st.spans.len < st.cfg.span_capacity {
		st.spans << traces.span_from_view(span)
		st.spans_written++
		return
	}
	match st.cfg.full_policy {
		.reject {
			st.spans_dropped++
			return errors.new_literal(err_sink_full, .limit_exceeded, 'memory sink span buffer full')
		}
		.drop_newest {
			st.spans_dropped++
			return
		}
		.drop_oldest {
			if st.spans.len > 0 {
				st.spans[0].destroy()
				for i := 0; i + 1 < st.spans.len; i++ {
					st.spans[i] = st.spans[i + 1]
				}
				st.spans[st.spans.len - 1] = traces.span_from_view(span)
				st.spans_overwritten++
				st.spans_written++
			}
			return
		}
		.unset {
			return errors.new_literal(err_invalid_config, .invalid_input, 'unset full policy')
		}
	}
}

fn mem_span_flush_cb(data voidptr) ! {
	mem_log_flush_cb(data)!
}

// log_sink_ref returns a LogSinkRef bound to s, failing if log_capacity == 0.
pub fn (s MemorySink) log_sink_ref() !logs.LogSinkRef {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized memory sink')
	}
	if s.state.cfg.log_capacity == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'memory sink log_capacity is 0')
	}
	return logs.new_log_sink_ref(mem_log_write_cb, mem_log_flush_cb, voidptr(s.state))
}

// span_sink_ref returns a SpanSinkRef bound to s, failing if span_capacity == 0.
pub fn (s MemorySink) span_sink_ref() !traces.SpanSinkRef {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized memory sink')
	}
	if s.state.cfg.span_capacity == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'memory sink span_capacity is 0')
	}
	return traces.new_span_sink_ref(mem_span_write_cb, mem_span_flush_cb, voidptr(s.state))
}

// log_len returns the number of retained log records in s.
pub fn (s MemorySink) log_len() int {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return 0
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	n := st.logs.len
	st.mtx.unlock()
	return n
}

// span_len returns the number of retained spans in s.
pub fn (s MemorySink) span_len() int {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return 0
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	n := st.spans.len
	st.mtx.unlock()
	return n
}

// log_clone_at returns an independent owned clone of the retained log record at index.
pub fn (s MemorySink) log_clone_at(index int) ?logs.LogRecord {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return none
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if index < 0 || index >= st.logs.len {
		return none
	}
	return st.logs[index].clone()
}

// span_clone_at returns an independent owned clone of the retained span at index.
pub fn (s MemorySink) span_clone_at(index int) ?traces.SpanData {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return none
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if index < 0 || index >= st.spans.len {
		return none
	}
	return st.spans[index].clone()
}

// clear destroys and removes all retained logs and spans from s.
pub fn (s MemorySink) clear() {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	for i := 0; i < st.logs.len; i++ {
		st.logs[i].destroy()
	}
	st.logs.clear()
	for i := 0; i < st.spans.len; i++ {
		st.spans[i].destroy()
	}
	st.spans.clear()
	st.mtx.unlock()
}

// stats returns a synchronized snapshot of MemorySink counters.
pub fn (s MemorySink) stats() SinkStats {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return SinkStats{}
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	res := SinkStats{
		logs_written:      st.logs_written
		logs_dropped:      st.logs_dropped
		logs_overwritten:  st.logs_overwritten
		spans_written:     st.spans_written
		spans_dropped:     st.spans_dropped
		spans_overwritten: st.spans_overwritten
	}
	st.mtx.unlock()
	return res
}

// is_closed reports whether s is closed or uninitialized.
pub fn (s MemorySink) is_closed() bool {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return true
	}
	mut st := unsafe { &MemorySinkState(s.state) }
	st.mtx.lock()
	c := st.closed
	st.mtx.unlock()
	return c
}

// close monotonically closes s (idempotent).
pub fn (mut s MemorySink) close() {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return
	}
	mut st := s.state
	st.mtx.lock()
	st.closed = true
	st.mtx.unlock()
}

// destroy frees s's retained records and heap state idempotently.
pub fn (mut s MemorySink) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	s.state = unsafe { nil }
	st.alive = false
	for i := 0; i < st.logs.len; i++ {
		st.logs[i].destroy()
	}
	if st.logs.cap > 0 {
		unsafe { st.logs.free() }
	}
	st.logs = []logs.LogRecord{}
	for i := 0; i < st.spans.len; i++ {
		st.spans[i].destroy()
	}
	if st.spans.cap > 0 {
		unsafe { st.spans.free() }
	}
	st.spans = []traces.SpanData{}
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	unsafe { free(st) }
}

pub struct RingSinkConfig {
pub:
	log_capacity  int // >= 0 (log_capacity + span_capacity >= 1)
	span_capacity int // >= 0
}

struct RingSinkState {
mut:
	mtx               &sync.Mutex = unsafe { nil }
	alive             bool
	closed            bool
	cfg               RingSinkConfig
	log_slots         []logs.LogRecord
	log_head          int
	log_count         int
	span_slots        []traces.SpanData
	span_head         int
	span_count        int
	logs_written      u64
	logs_overwritten  u64
	spans_written     u64
	spans_overwritten u64
}

// RingSink is an O(1) slot-replacement circular overwrite-oldest sink.
pub struct RingSink {
mut:
	state &RingSinkState = unsafe { nil }
}

// new_ring_sink constructs a validated RingSink.
pub fn new_ring_sink(cfg RingSinkConfig) !RingSink {
	if cfg.log_capacity < 0 || cfg.span_capacity < 0
		|| cfg.log_capacity + cfg.span_capacity < 1 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid ring sink config')
	}
	st := &RingSinkState{
		mtx:        sync.new_mutex()
		alive:      true
		closed:     false
		cfg:        cfg
		log_slots:  []logs.LogRecord{len: cfg.log_capacity}
		span_slots: []traces.SpanData{len: cfg.span_capacity}
	}
	return RingSink{
		state: st
	}
}

fn ring_log_write_cb(data voidptr, rec logs.LogRecordView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized ring sink')
	}
	mut st := unsafe { &RingSinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed ring sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed ring sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'ring sink is closed')
	}
	cap := st.cfg.log_capacity
	if st.log_count < cap {
		idx := (st.log_head + st.log_count) % cap
		st.log_slots[idx] = logs.record_from_view(rec)
		st.log_count++
		st.logs_written++
		return
	}
	idx := st.log_head
	st.log_slots[idx].destroy()
	st.log_slots[idx] = logs.record_from_view(rec)
	st.log_head = (st.log_head + 1) % cap
	st.logs_overwritten++
	st.logs_written++
}

fn ring_log_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized ring sink')
	}
	mut st := unsafe { &RingSinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed ring sink')
	}
	st.mtx.lock()
	closed := st.closed
	alive := st.alive
	st.mtx.unlock()
	if !alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed ring sink')
	}
	if closed {
		return errors.new_literal(err_closed, .closed, 'ring sink is closed')
	}
}

fn ring_span_write_cb(data voidptr, span traces.SpanView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized ring sink')
	}
	mut st := unsafe { &RingSinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed ring sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed ring sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'ring sink is closed')
	}
	cap := st.cfg.span_capacity
	if st.span_count < cap {
		idx := (st.span_head + st.span_count) % cap
		st.span_slots[idx] = traces.span_from_view(span)
		st.span_count++
		st.spans_written++
		return
	}
	idx := st.span_head
	st.span_slots[idx].destroy()
	st.span_slots[idx] = traces.span_from_view(span)
	st.span_head = (st.span_head + 1) % cap
	st.spans_overwritten++
	st.spans_written++
}

fn ring_span_flush_cb(data voidptr) ! {
	ring_log_flush_cb(data)!
}

// log_sink_ref returns a LogSinkRef bound to s, failing if log_capacity == 0.
pub fn (s RingSink) log_sink_ref() !logs.LogSinkRef {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized ring sink')
	}
	if s.state.cfg.log_capacity == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'ring sink log_capacity is 0')
	}
	return logs.new_log_sink_ref(ring_log_write_cb, ring_log_flush_cb, voidptr(s.state))
}

// span_sink_ref returns a SpanSinkRef bound to s, failing if span_capacity == 0.
pub fn (s RingSink) span_sink_ref() !traces.SpanSinkRef {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized ring sink')
	}
	if s.state.cfg.span_capacity == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'ring sink span_capacity is 0')
	}
	return traces.new_span_sink_ref(ring_span_write_cb, ring_span_flush_cb, voidptr(s.state))
}

// log_len returns the number of retained log records in s.
pub fn (s RingSink) log_len() int {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return 0
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	n := st.log_count
	st.mtx.unlock()
	return n
}

// span_len returns the number of retained spans in s.
pub fn (s RingSink) span_len() int {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return 0
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	n := st.span_count
	st.mtx.unlock()
	return n
}

// log_clone_at returns an independent owned clone of the retained log at index (0 = oldest).
pub fn (s RingSink) log_clone_at(index int) ?logs.LogRecord {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return none
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if index < 0 || index >= st.log_count {
		return none
	}
	phys := (st.log_head + index) % st.cfg.log_capacity
	return st.log_slots[phys].clone()
}

// span_clone_at returns an independent owned clone of the retained span at index (0 = oldest).
pub fn (s RingSink) span_clone_at(index int) ?traces.SpanData {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return none
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if index < 0 || index >= st.span_count {
		return none
	}
	phys := (st.span_head + index) % st.cfg.span_capacity
	return st.span_slots[phys].clone()
}

// clear destroys all retained records in s and resets lengths to 0.
pub fn (s RingSink) clear() {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	for i := 0; i < st.log_count; i++ {
		phys := (st.log_head + i) % st.cfg.log_capacity
		st.log_slots[phys].destroy()
	}
	st.log_head = 0
	st.log_count = 0
	for i := 0; i < st.span_count; i++ {
		phys := (st.span_head + i) % st.cfg.span_capacity
		st.span_slots[phys].destroy()
	}
	st.span_head = 0
	st.span_count = 0
	st.mtx.unlock()
}

// stats returns a synchronized snapshot of RingSink counters.
pub fn (s RingSink) stats() SinkStats {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return SinkStats{}
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	res := SinkStats{
		logs_written:      st.logs_written
		logs_overwritten:  st.logs_overwritten
		spans_written:     st.spans_written
		spans_overwritten: st.spans_overwritten
	}
	st.mtx.unlock()
	return res
}

// is_closed reports whether s is closed or uninitialized.
pub fn (s RingSink) is_closed() bool {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return true
	}
	mut st := unsafe { &RingSinkState(s.state) }
	st.mtx.lock()
	c := st.closed
	st.mtx.unlock()
	return c
}

// close monotonically closes s (idempotent).
pub fn (mut s RingSink) close() {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return
	}
	mut st := s.state
	st.mtx.lock()
	st.closed = true
	st.mtx.unlock()
}

// destroy frees s's retained records and heap state idempotently.
pub fn (mut s RingSink) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	s.state = unsafe { nil }
	st.alive = false
	for i := 0; i < st.log_slots.len; i++ {
		st.log_slots[i].destroy()
	}
	if st.log_slots.cap > 0 {
		unsafe { st.log_slots.free() }
	}
	st.log_slots = []logs.LogRecord{}
	for i := 0; i < st.span_slots.len; i++ {
		st.span_slots[i].destroy()
	}
	if st.span_slots.cap > 0 {
		unsafe { st.span_slots.free() }
	}
	st.span_slots = []traces.SpanData{}
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	unsafe { free(st) }
}

// Formatting helpers

struct BoundedWriter {
mut:
	max_len  int
	overflow bool
}

fn (mut w BoundedWriter) push_byte(mut buf []u8, b u8) {
	if w.overflow || buf.len >= w.max_len {
		w.overflow = true
		return
	}
	buf << b
}

fn (mut w BoundedWriter) push_raw(mut buf []u8, s string) {
	if w.overflow || s.len > w.max_len - buf.len {
		w.overflow = true
		return
	}
	for i := 0; i < s.len; i++ {
		buf << s[i]
	}
}

fn hex_digit_lower(n u8) u8 {
	if n < 10 {
		return u8(`0` + n)
	}
	return u8(`a` + (n - 10))
}

fn (mut w BoundedWriter) push_json_str(mut buf []u8, s string) {
	w.push_byte(mut buf, `"`)
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b == `"` {
			w.push_raw(mut buf, '\\"')
		} else if b == `\\` {
			w.push_raw(mut buf, '\\\\')
		} else if b == `\b` {
			w.push_raw(mut buf, '\\b')
		} else if b == `\f` {
			w.push_raw(mut buf, '\\f')
		} else if b == `\n` {
			w.push_raw(mut buf, '\\n')
		} else if b == `\r` {
			w.push_raw(mut buf, '\\r')
		} else if b == `\t` {
			w.push_raw(mut buf, '\\t')
		} else if b < 0x20 {
			w.push_raw(mut buf, '\\u00')
			w.push_byte(mut buf, hex_digit_lower(b >> 4))
			w.push_byte(mut buf, hex_digit_lower(b & 0x0f))
		} else {
			w.push_byte(mut buf, b)
		}
	}
	w.push_byte(mut buf, `"`)
}

fn (mut w BoundedWriter) push_u64(mut buf []u8, v u64) {
	if v == 0 {
		w.push_byte(mut buf, `0`)
		return
	}
	mut digits := [24]u8{}
	mut idx := 0
	mut cur := v
	for cur > 0 {
		digits[idx] = u8(`0` + (cur % 10))
		cur /= 10
		idx++
	}
	for idx > 0 {
		idx--
		w.push_byte(mut buf, digits[idx])
	}
}

fn (mut w BoundedWriter) push_i64(mut buf []u8, v i64) {
	if v >= 0 {
		w.push_u64(mut buf, u64(v))
		return
	}
	w.push_byte(mut buf, `-`)
	// Avoid signed negation overflow on min_i64.
	if v == -9223372036854775807 - 1 {
		w.push_raw(mut buf, '9223372036854775808')
		return
	}
	w.push_u64(mut buf, u64(-v))
}

fn (mut w BoundedWriter) push_f64(mut buf []u8, v f64) ! {
	if math.is_nan(v) || math.is_inf(v, 0) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite float in formatter')
	}
	if v == 0.0 {
		w.push_byte(mut buf, `0`)
		return
	}
	s := v.str()
	w.push_raw(mut buf, s)
	unsafe { s.free() }
}

fn (mut w BoundedWriter) push_bool(mut buf []u8, v bool) {
	if v {
		w.push_raw(mut buf, 'true')
	} else {
		w.push_raw(mut buf, 'false')
	}
}

fn (mut w BoundedWriter) push_timestamp_json(mut buf []u8, ts bclock.Timestamp) ! {
	if !ts.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid timestamp in formatter')
	}
	s := ts.format_rfc3339_utc() or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'failed to format timestamp')
	}
	w.push_json_str(mut buf, s)
	unsafe { s.free() }
}

fn (mut w BoundedWriter) push_trace_id(mut buf []u8, id observe.TraceId) ! {
	mut hex := []u8{len: 32}
	defer {
		if hex.cap > 0 {
			unsafe { hex.free() }
		}
	}
	id.format_hex_into(mut hex) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid trace_id in formatter')
	}
	w.push_byte(mut buf, `"`)
	for i := 0; i < 32; i++ {
		w.push_byte(mut buf, hex[i])
	}
	w.push_byte(mut buf, `"`)
}

fn (mut w BoundedWriter) push_span_id(mut buf []u8, id observe.SpanId) ! {
	mut hex := []u8{len: 16}
	defer {
		if hex.cap > 0 {
			unsafe { hex.free() }
		}
	}
	id.format_hex_into(mut hex) or {
		errors.destroy_error(err)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid span_id in formatter')
	}
	w.push_byte(mut buf, `"`)
	for i := 0; i < 16; i++ {
		w.push_byte(mut buf, hex[i])
	}
	w.push_byte(mut buf, `"`)
}

fn (mut w BoundedWriter) push_hex_byte_json(mut buf []u8, val u8) {
	w.push_byte(mut buf, `"`)
	w.push_byte(mut buf, hex_digit_lower(val >> 4))
	w.push_byte(mut buf, hex_digit_lower(val & 0x0f))
	w.push_byte(mut buf, `"`)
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

fn validate_attr_view(av observe.AttrView) ! {
	if av.key.len == 0 || has_control_bytes(av.key) || !observe.is_valid_utf8(av.key) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid attribute key in formatter')
	}
	if av.kind == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'unset attribute kind in formatter')
	}
	if av.kind == .str_val || av.kind == .redacted {
		if !observe.is_valid_utf8(av.str_val) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid utf8 in attribute string')
		}
	}
	if av.kind == .float_val && (math.is_nan(av.float_val) || math.is_inf(av.float_val, 0)) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite float attribute in formatter')
	}
}

fn (mut w BoundedWriter) push_attrs_json(mut buf []u8, attrs []observe.AttrView) ! {
	w.push_byte(mut buf, `[`)
	for i := 0; i < attrs.len; i++ {
		av := attrs[i]
		validate_attr_view(av)!
		if i > 0 {
			w.push_byte(mut buf, `,`)
		}
		w.push_raw(mut buf, '{"k":')
		w.push_json_str(mut buf, av.key)
		w.push_raw(mut buf, ',"t":')
		match av.kind {
			.str_val {
				w.push_raw(mut buf, '"str","v":')
				w.push_json_str(mut buf, av.str_val)
			}
			.int_val {
				w.push_raw(mut buf, '"int","v":')
				w.push_i64(mut buf, av.int_val)
			}
			.uint_val {
				w.push_raw(mut buf, '"uint","v":')
				w.push_u64(mut buf, av.uint_val)
			}
			.float_val {
				w.push_raw(mut buf, '"float","v":')
				w.push_f64(mut buf, av.float_val)!
			}
			.bool_val {
				w.push_raw(mut buf, '"bool","v":')
				w.push_bool(mut buf, av.bool_val)
			}
			.redacted {
				w.push_raw(mut buf, '"redacted","v":')
				rep := if av.str_val.len > 0 { av.str_val } else { '[REDACTED]' }
				w.push_json_str(mut buf, rep)
			}
			.unset {
				return errors.new_literal(err_invalid_input, .invalid_input, 'unset attribute kind')
			}
		}
		w.push_byte(mut buf, `}`)
	}
	w.push_byte(mut buf, `]`)
}

fn format_log_jsonl_into(rec logs.LogRecordView, max_bytes int, mut out []u8) ! {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_bytes must be > 0')
	}
	if rec.level == .unset || !rec.timestamp.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid log record level or timestamp')
	}
	if rec.target.len == 0 || has_control_bytes(rec.target) || !observe.is_valid_utf8(rec.target) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid log record target')
	}
	if !observe.is_valid_utf8(rec.message) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid utf8 in log record message')
	}
	if rec.has_trace && !rec.trace_ctx.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid trace context in log record')
	}
	unsafe {
		out.len = 0
	}
	mut w := BoundedWriter{
		max_len: max_bytes
	}
	w.push_raw(mut out, '{"ts":')
	w.push_timestamp_json(mut out, rec.timestamp)!
	w.push_raw(mut out, ',"level":')
	w.push_json_str(mut out, logs.level_name(rec.level))
	w.push_raw(mut out, ',"target":')
	w.push_json_str(mut out, rec.target)
	w.push_raw(mut out, ',"msg":')
	w.push_json_str(mut out, rec.message)
	w.push_raw(mut out, ',"msg_redacted":')
	w.push_bool(mut out, rec.message_redacted)
	if rec.has_trace {
		w.push_raw(mut out, ',"trace_id":')
		w.push_trace_id(mut out, rec.trace_ctx.trace_id())!
		w.push_raw(mut out, ',"span_id":')
		w.push_span_id(mut out, rec.trace_ctx.span_id())!
		w.push_raw(mut out, ',"trace_flags":')
		w.push_hex_byte_json(mut out, rec.trace_ctx.flags().raw())
	}
	w.push_raw(mut out, ',"attrs":')
	w.push_attrs_json(mut out, rec.attrs)!
	w.push_raw(mut out, '}\n')
	if w.overflow {
		return errors.new_literal(err_line_too_long, .limit_exceeded, 'formatted log line exceeds max_bytes')
	}
}

// format_log_jsonl formats rec as a deterministic single-line JSONL record bounded by max_bytes.
pub fn format_log_jsonl(rec logs.LogRecordView, max_bytes int) !string {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_bytes must be > 0')
	}
	mut out := []u8{cap: max_bytes}
	defer {
		if out.cap > 0 {
			unsafe { out.free() }
		}
	}
	format_log_jsonl_into(rec, max_bytes, mut out)!
	return alloc_owned_string(out)
}

fn format_span_jsonl_into(span traces.SpanView, max_bytes int, mut out []u8) ! {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_bytes must be > 0')
	}
	if span.kind == .unset || !span.trace_ctx.is_valid()
		|| !span.start_time.is_valid() || !span.end_time.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid span view fields')
	}
	if span.has_parent && !span.parent_span_id.is_valid() {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid parent_span_id in span')
	}
	if span.scope_name.len == 0 || has_control_bytes(span.scope_name)
		|| !observe.is_valid_utf8(span.scope_name) || span.name.len == 0
		|| !observe.is_valid_utf8(span.name)
		|| !observe.is_valid_utf8(span.status_description) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid span strings')
	}
	unsafe {
		out.len = 0
	}
	mut w := BoundedWriter{
		max_len: max_bytes
	}
	w.push_raw(mut out, '{"scope":')
	w.push_json_str(mut out, span.scope_name)
	w.push_raw(mut out, ',"name":')
	w.push_json_str(mut out, span.name)
	w.push_raw(mut out, ',"kind":')
	w.push_json_str(mut out, traces.span_kind_name(span.kind))
	w.push_raw(mut out, ',"trace_id":')
	w.push_trace_id(mut out, span.trace_ctx.trace_id())!
	w.push_raw(mut out, ',"span_id":')
	w.push_span_id(mut out, span.trace_ctx.span_id())!
	if span.has_parent {
		w.push_raw(mut out, ',"parent_span_id":')
		w.push_span_id(mut out, span.parent_span_id)!
	}
	w.push_raw(mut out, ',"trace_flags":')
	w.push_hex_byte_json(mut out, span.trace_ctx.flags().raw())
	w.push_raw(mut out, ',"start":')
	w.push_timestamp_json(mut out, span.start_time)!
	w.push_raw(mut out, ',"end":')
	w.push_timestamp_json(mut out, span.end_time)!
	w.push_raw(mut out, ',"duration_ns":')
	w.push_u64(mut out, span.duration_ns)
	w.push_raw(mut out, ',"status":')
	w.push_json_str(mut out, traces.span_status_name(span.status))
	w.push_raw(mut out, ',"status_desc":')
	w.push_json_str(mut out, span.status_description)
	w.push_raw(mut out, ',"dropped_attrs":')
	w.push_u64(mut out, u64(span.dropped_attrs))
	w.push_raw(mut out, ',"dropped_events":')
	w.push_u64(mut out, u64(span.dropped_events))
	w.push_raw(mut out, ',"attrs":')
	w.push_attrs_json(mut out, span.attrs)!
	w.push_raw(mut out, ',"events":[')
	for i := 0; i < span.events.len; i++ {
		ev := span.events[i]
		if ev.name.len == 0 || !observe.is_valid_utf8(ev.name) || !ev.timestamp.is_valid() {
			return errors.new_literal(err_invalid_input, .invalid_input, 'invalid span event')
		}
		if i > 0 {
			w.push_byte(mut out, `,`)
		}
		w.push_raw(mut out, '{"name":')
		w.push_json_str(mut out, ev.name)
		w.push_raw(mut out, ',"ts":')
		w.push_timestamp_json(mut out, ev.timestamp)!
		w.push_raw(mut out, ',"offset_ns":')
		w.push_u64(mut out, ev.offset_ns)
		w.push_raw(mut out, ',"attrs":')
		w.push_attrs_json(mut out, ev.attrs)!
		w.push_byte(mut out, `}`)
	}
	w.push_raw(mut out, ']}\n')
	if w.overflow {
		return errors.new_literal(err_line_too_long, .limit_exceeded, 'formatted span line exceeds max_bytes')
	}
}

// format_span_jsonl formats span as a deterministic single-line JSONL record bounded by max_bytes.
pub fn format_span_jsonl(span traces.SpanView, max_bytes int) !string {
	if max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'max_bytes must be > 0')
	}
	mut out := []u8{cap: max_bytes}
	defer {
		if out.cap > 0 {
			unsafe { out.free() }
		}
	}
	format_span_jsonl_into(span, max_bytes, mut out)!
	return alloc_owned_string(out)
}

fn labels_are_sorted(labels []meters.LabelEntry) bool {
	for i := 1; i < labels.len; i++ {
		if labels[i - 1].key > labels[i].key {
			return false
		}
	}
	return true
}

fn kth_sorted_label(labels []meters.LabelEntry, rank int) meters.LabelEntry {
	if labels_are_sorted(labels) {
		return labels[rank]
	}
	for i := 0; i < labels.len; i++ {
		mut smaller := 0
		ki := labels[i].key
		for j := 0; j < labels.len; j++ {
			if labels[j].key < ki {
				smaller++
			}
		}
		if smaller == rank {
			return labels[i]
		}
	}
	return labels[rank]
}

fn kth_sorted_nonempty_label(labels []meters.LabelEntry, rank int) meters.LabelEntry {
	if labels_are_sorted(labels) {
		mut seen := 0
		for i := 0; i < labels.len; i++ {
			if labels[i].value.len > 0 {
				if seen == rank {
					return labels[i]
				}
				seen++
			}
		}
	}
	for i := 0; i < labels.len; i++ {
		if labels[i].value.len == 0 {
			continue
		}
		mut smaller := 0
		ki := labels[i].key
		for j := 0; j < labels.len; j++ {
			if labels[j].value.len > 0 && labels[j].key < ki {
				smaller++
			}
		}
		if smaller == rank {
			return labels[i]
		}
	}
	return meters.LabelEntry{}
}

fn effective_label_count(sr meters.SeriesSnapshot, ignore_empty_values bool) int {
	if sr.overflow_bucket {
		return 1
	}
	if !ignore_empty_values {
		return sr.labels.len
	}
	mut count := 0
	for i := 0; i < sr.labels.len; i++ {
		if sr.labels[i].value.len > 0 {
			count++
		}
	}
	return count
}

fn effective_kth_label(sr meters.SeriesSnapshot, rank int, ignore_empty_values bool) meters.LabelEntry {
	if sr.overflow_bucket {
		return meters.LabelEntry{
			key:   '__overflow__'
			value: 'true'
		}
	}
	if ignore_empty_values {
		return kth_sorted_nonempty_label(sr.labels, rank)
	}
	return kth_sorted_label(sr.labels, rank)
}

fn compare_series_canonical(a meters.SeriesSnapshot, b meters.SeriesSnapshot, ignore_empty_values bool) int {
	al := effective_label_count(a, ignore_empty_values)
	bl := effective_label_count(b, ignore_empty_values)
	min_len := if al < bl { al } else { bl }
	for i := 0; i < min_len; i++ {
		la := effective_kth_label(a, i, ignore_empty_values)
		lb := effective_kth_label(b, i, ignore_empty_values)
		if la.key < lb.key {
			return -1
		}
		if la.key > lb.key {
			return 1
		}
		if la.value < lb.value {
			return -1
		}
		if la.value > lb.value {
			return 1
		}
	}
	if al < bl {
		return -1
	}
	if al > bl {
		return 1
	}
	return 0
}

fn eq_sub_sinks(s string, offset int, lit string) bool {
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
	if rem == 7 && eq_sub_sinks(candidate, hist_name.len, '_bucket') {
		return true
	}
	if rem == 4 && eq_sub_sinks(candidate, hist_name.len, '_sum') {
		return true
	}
	if rem == 6 && eq_sub_sinks(candidate, hist_name.len, '_count') {
		return true
	}
	return false
}

fn is_valid_prom_metric_name(name string) bool {
	if name == '' || name.len > 128 {
		return false
	}
	b0 := name[0]
	if !((b0 >= `a` && b0 <= `z`) || (b0 >= `A` && b0 <= `Z`) || b0 == `_` || b0 == `:`) {
		return false
	}
	for i := 1; i < name.len; i++ {
		b := name[i]
		if !((b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`)
			|| b == `_` || b == `:`) {
			return false
		}
	}
	return true
}

fn is_valid_prom_label_key(key string) bool {
	if key == '' {
		return false
	}
	b0 := key[0]
	if !((b0 >= `a` && b0 <= `z`) || (b0 >= `A` && b0 <= `Z`) || b0 == `_`) {
		return false
	}
	for i := 1; i < key.len; i++ {
		b := key[i]
		if !((b >= `a` && b <= `z`) || (b >= `A` && b <= `Z`) || (b >= `0` && b <= `9`)
			|| b == `_`) {
			return false
		}
	}
	return true
}

fn has_prom_forbidden_control_bytes(s string) bool {
	for i := 0; i < s.len; i++ {
		b := s[i]
		if (b < 0x20 && b != `\n` && b != `\t`) || b == 0x7f {
			return true
		}
	}
	return false
}

fn validate_metric_snapshot(m meters.MetricSnapshot, for_prom_text bool) ! {
	if !is_valid_prom_metric_name(m.name) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid metric name')
	}
	if has_control_bytes(m.unit) || !observe.is_valid_utf8(m.unit)
		|| !observe.is_valid_utf8(m.description) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid metric metadata')
	}
	if for_prom_text && has_prom_forbidden_control_bytes(m.description) {
		return errors.new_literal(err_invalid_input, .invalid_input, 'forbidden control byte in metric description')
	}
	if m.kind == .unset {
		return errors.new_literal(err_invalid_input, .invalid_input, 'unset metric kind')
	}
	if m.kind == .histogram {
		if m.bounds.len < 1 {
			return errors.new_literal(err_invalid_input, .invalid_input, 'histogram must have at least one bound')
		}
		for bi := 0; bi < m.bounds.len; bi++ {
			if math.is_nan(m.bounds[bi]) || math.is_inf(m.bounds[bi], 0) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite histogram bound')
			}
			if bi > 0 && m.bounds[bi - 1] >= m.bounds[bi] {
				return errors.new_literal(err_invalid_input, .invalid_input, 'histogram bounds must be strictly ascending')
			}
		}
	} else {
		for bi := 0; bi < m.bounds.len; bi++ {
			if math.is_nan(m.bounds[bi]) || math.is_inf(m.bounds[bi], 0) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite histogram bound')
			}
		}
	}
	for si := 0; si < m.series.len; si++ {
		sr := m.series[si]
		if sr.overflow_bucket {
			if sr.labels.len > 1
				|| (sr.labels.len == 1 && (sr.labels[0].key != '__overflow__' || sr.labels[0].value != 'true')) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'invalid labels on overflow bucket series')
			}
		}
		for li := 0; li < sr.labels.len; li++ {
			le := sr.labels[li]
			if !is_valid_prom_label_key(le.key) || !observe.is_valid_utf8(le.key)
				|| !observe.is_valid_utf8(le.value) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'invalid metric label')
			}
			if !sr.overflow_bucket && le.key.len >= 2 && le.key[0] == `_` && le.key[1] == `_` {
				return errors.new_literal(err_invalid_input, .invalid_input, 'reserved double-underscore label on non-overflow series')
			}
			if for_prom_text && has_prom_forbidden_control_bytes(le.value) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'forbidden control byte in metric label value')
			}
			if m.kind == .histogram && le.key == 'le' {
				return errors.new_literal(err_invalid_input, .invalid_input, 'reserved le label on histogram')
			}
			for lj := 0; lj < li; lj++ {
				if sr.labels[lj].key == le.key {
					return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate metric label key')
				}
			}
		}
		if m.kind == .gauge && (math.is_nan(sr.gauge_val) || math.is_inf(sr.gauge_val, 0)) {
			return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite gauge value')
		}
		if m.kind == .histogram {
			if sr.hist_buckets.len != m.bounds.len + 1 {
				return errors.new_literal(err_invalid_input, .invalid_input, 'histogram bucket count mismatch')
			}
			if math.is_nan(sr.hist_sum) || math.is_inf(sr.hist_sum, 0) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite histogram sum')
			}
			if sr.hist_count > 0 && (math.is_nan(sr.hist_min) || math.is_inf(sr.hist_min, 0)
				|| math.is_nan(sr.hist_max) || math.is_inf(sr.hist_max, 0)) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'non-finite histogram min/max')
			}
			mut bucket_sum := u64(0)
			for bi := 0; bi < sr.hist_buckets.len; bi++ {
				bcount := sr.hist_buckets[bi]
				if bcount > (~u64(0)) - bucket_sum {
					return errors.new_literal(err_invalid_input, .invalid_input, 'histogram bucket sum overflow')
				}
				bucket_sum += bcount
			}
			if bucket_sum != sr.hist_count {
				return errors.new_literal(err_invalid_input, .invalid_input, 'histogram bucket sum mismatch')
			}
		}
	}
	if m.series.len >= 2 {
		s_order := sorted_series_indices(m.series, for_prom_text)
		defer {
			if s_order.cap > 0 {
				unsafe { s_order.free() }
			}
		}
		for si := 1; si < s_order.len; si++ {
			if compare_series_canonical(m.series[s_order[si - 1]], m.series[s_order[si]],
				for_prom_text) == 0 {
				return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate effective metric series')
			}
		}
	}
}

fn validate_snapshot_metric_names(metrics []meters.MetricSnapshot, m_order []int) ! {
	for mi := 1; mi < m_order.len; mi++ {
		if metrics[m_order[mi - 1]].name == metrics[m_order[mi]].name {
			return errors.new_literal(err_invalid_input, .invalid_input, 'duplicate metric name in snapshot')
		}
	}
	for i := 0; i < metrics.len; i++ {
		if metrics[i].kind != .histogram {
			continue
		}
		hname := metrics[i].name
		for j := 0; j < metrics.len; j++ {
			if i != j && is_hist_derived_name(metrics[j].name, hname) {
				return errors.new_literal(err_invalid_input, .invalid_input, 'metric name collides with histogram suffix')
			}
		}
	}
}

fn sorted_metric_indices(metrics []meters.MetricSnapshot) []int {
	mut order := []int{cap: metrics.len}
	for i := 0; i < metrics.len; i++ {
		order << i
		mut j := order.len - 1
		for j > 0 && metrics[order[j - 1]].name > metrics[order[j]].name {
			tmp := order[j - 1]
			order[j - 1] = order[j]
			order[j] = tmp
			j--
		}
	}
	return order
}

fn series_idx_sift_down(series []meters.SeriesSnapshot, mut order []int, start int, limit int, ignore_empty_values bool) {
	mut idx := start
	for {
		left := 2 * idx + 1
		if left >= limit {
			break
		}
		mut largest := left
		right := left + 1
		if right < limit
			&& compare_series_canonical(series[order[right]], series[order[left]], ignore_empty_values) > 0 {
			largest = right
		}
		if compare_series_canonical(series[order[largest]], series[order[idx]], ignore_empty_values) > 0 {
			tmp := order[idx]
			order[idx] = order[largest]
			order[largest] = tmp
			idx = largest
		} else {
			break
		}
	}
}

fn sorted_series_indices(series []meters.SeriesSnapshot, ignore_empty_values bool) []int {
	n := series.len
	mut order := []int{cap: n}
	for i := 0; i < n; i++ {
		order << i
	}
	if n < 2 {
		return order
	}
	for i := n / 2 - 1; i >= 0; i-- {
		series_idx_sift_down(series, mut order, i, n, ignore_empty_values)
	}
	for end := n - 1; end > 0; end-- {
		tmp := order[0]
		order[0] = order[end]
		order[end] = tmp
		series_idx_sift_down(series, mut order, 0, end, ignore_empty_values)
	}
	return order
}

fn format_metrics_jsonl_into(snap &meters.MeterSnapshot, max_bytes int, mut out []u8) ! {
	if snap == unsafe { nil } || max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot or max_bytes')
	}
	for mi := 0; mi < snap.metrics.len; mi++ {
		validate_metric_snapshot(snap.metrics[mi], false)!
	}
	m_order := sorted_metric_indices(snap.metrics)
	defer {
		if m_order.cap > 0 {
			unsafe { m_order.free() }
		}
	}
	validate_snapshot_metric_names(snap.metrics, m_order)!
	unsafe {
		out.len = 0
	}
	mut w := BoundedWriter{
		max_len: max_bytes
	}
	for mi := 0; mi < m_order.len; mi++ {
		m := snap.metrics[m_order[mi]]
		s_order := sorted_series_indices(m.series, false)
		for si := 0; si < s_order.len; si++ {
			sr := m.series[s_order[si]]
			w.push_raw(mut out, '{"name":')
			w.push_json_str(mut out, m.name)
			w.push_raw(mut out, ',"unit":')
			w.push_json_str(mut out, m.unit)
			w.push_raw(mut out, ',"desc":')
			w.push_json_str(mut out, m.description)
			w.push_raw(mut out, ',"kind":')
			match m.kind {
				.counter {
					w.push_raw(mut out, '"counter"')
				}
				.gauge {
					w.push_raw(mut out, '"gauge"')
				}
				.histogram {
					w.push_raw(mut out, '"histogram"')
				}
				.unset {
					if s_order.cap > 0 {
						unsafe { s_order.free() }
					}
					return errors.new_literal(err_invalid_input, .invalid_input, 'unset metric kind')
				}
			}
			w.push_raw(mut out, ',"labels":[')
			for li := 0; li < sr.labels.len; li++ {
				if li > 0 {
					w.push_byte(mut out, `,`)
				}
				le := kth_sorted_label(sr.labels, li)
				w.push_raw(mut out, '{"k":')
				w.push_json_str(mut out, le.key)
				w.push_raw(mut out, ',"v":')
				w.push_json_str(mut out, le.value)
				w.push_byte(mut out, `}`)
			}
			w.push_raw(mut out, '],"overflow":')
			w.push_bool(mut out, sr.overflow_bucket)
			match m.kind {
				.counter {
					w.push_raw(mut out, ',"value":')
					w.push_u64(mut out, sr.counter_val)
				}
				.gauge {
					w.push_raw(mut out, ',"value":')
					w.push_f64(mut out, sr.gauge_val) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
				}
				.histogram {
					w.push_raw(mut out, ',"count":')
					w.push_u64(mut out, sr.hist_count)
					w.push_raw(mut out, ',"sum":')
					w.push_f64(mut out, sr.hist_sum) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
					w.push_raw(mut out, ',"min":')
					w.push_f64(mut out, if sr.hist_count == 0 { 0.0 } else { sr.hist_min }) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
					w.push_raw(mut out, ',"max":')
					w.push_f64(mut out, if sr.hist_count == 0 { 0.0 } else { sr.hist_max }) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
					w.push_raw(mut out, ',"bounds":[')
					for bi := 0; bi < m.bounds.len; bi++ {
						if bi > 0 {
							w.push_byte(mut out, `,`)
						}
						w.push_f64(mut out, m.bounds[bi]) or {
							if s_order.cap > 0 {
								unsafe { s_order.free() }
							}
							return err
						}
					}
					w.push_raw(mut out, '],"buckets":[')
					for bi := 0; bi < sr.hist_buckets.len; bi++ {
						if bi > 0 {
							w.push_byte(mut out, `,`)
						}
						w.push_u64(mut out, sr.hist_buckets[bi])
					}
					w.push_byte(mut out, `]`)
				}
				.unset {}
			}
			w.push_raw(mut out, '}\n')
		}
		if s_order.cap > 0 {
			unsafe { s_order.free() }
		}
	}
	if w.overflow {
		return errors.new_literal(err_line_too_long, .limit_exceeded, 'formatted metrics jsonl exceeds max_bytes')
	}
}

// format_metrics_jsonl formats snap as deterministic sorted JSONL lines bounded by max_bytes.
pub fn format_metrics_jsonl(snap &meters.MeterSnapshot, max_bytes int) !string {
	if snap == unsafe { nil } || max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot or max_bytes')
	}
	mut out := []u8{cap: max_bytes}
	defer {
		if out.cap > 0 {
			unsafe { out.free() }
		}
	}
	format_metrics_jsonl_into(snap, max_bytes, mut out)!
	return alloc_owned_string(out)
}

fn (mut w BoundedWriter) push_prom_help_escaped(mut buf []u8, s string) {
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b == `\\` {
			w.push_raw(mut buf, '\\\\')
		} else if b == `\n` {
			w.push_raw(mut buf, '\\n')
		} else {
			w.push_byte(mut buf, b)
		}
	}
}

fn (mut w BoundedWriter) push_prom_label_escaped(mut buf []u8, s string) {
	for i := 0; i < s.len; i++ {
		b := s[i]
		if b == `\\` {
			w.push_raw(mut buf, '\\\\')
		} else if b == `"` {
			w.push_raw(mut buf, '\\"')
		} else if b == `\n` {
			w.push_raw(mut buf, '\\n')
		} else {
			w.push_byte(mut buf, b)
		}
	}
}

fn (mut w BoundedWriter) push_prom_labels(mut buf []u8, labels []meters.LabelEntry, overflow bool) {
	has_ov := overflow && labels.len == 0
	if labels.len == 0 && !has_ov {
		return
	}
	w.push_byte(mut buf, `{`)
	for i := 0; i < labels.len; i++ {
		if i > 0 {
			w.push_byte(mut buf, `,`)
		}
		le := kth_sorted_label(labels, i)
		w.push_raw(mut buf, le.key)
		w.push_raw(mut buf, '="')
		w.push_prom_label_escaped(mut buf, le.value)
		w.push_byte(mut buf, `"`)
	}
	if has_ov {
		if labels.len > 0 {
			w.push_byte(mut buf, `,`)
		}
		w.push_raw(mut buf, '__overflow__="true"')
	}
	w.push_byte(mut buf, `}`)
}

fn (mut w BoundedWriter) push_prom_bucket_labels(mut buf []u8, labels []meters.LabelEntry, overflow bool, le_bound f64, is_inf bool) ! {
	has_ov := overflow && labels.len == 0
	w.push_byte(mut buf, `{`)
	mut wrote := false
	for i := 0; i < labels.len; i++ {
		if wrote {
			w.push_byte(mut buf, `,`)
		}
		le := kth_sorted_label(labels, i)
		w.push_raw(mut buf, le.key)
		w.push_raw(mut buf, '="')
		w.push_prom_label_escaped(mut buf, le.value)
		w.push_byte(mut buf, `"`)
		wrote = true
	}
	if has_ov {
		if wrote {
			w.push_byte(mut buf, `,`)
		}
		w.push_raw(mut buf, '__overflow__="true"')
		wrote = true
	}
	if wrote {
		w.push_byte(mut buf, `,`)
	}
	w.push_raw(mut buf, 'le="')
	if is_inf {
		w.push_raw(mut buf, '+Inf')
	} else {
		w.push_f64(mut buf, le_bound)!
	}
	w.push_raw(mut buf, '"}')
}

fn format_metrics_text_into(snap &meters.MeterSnapshot, max_bytes int, mut out []u8) ! {
	if snap == unsafe { nil } || max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot or max_bytes')
	}
	for mi := 0; mi < snap.metrics.len; mi++ {
		validate_metric_snapshot(snap.metrics[mi], true)!
	}
	m_order := sorted_metric_indices(snap.metrics)
	defer {
		if m_order.cap > 0 {
			unsafe { m_order.free() }
		}
	}
	validate_snapshot_metric_names(snap.metrics, m_order)!
	unsafe {
		out.len = 0
	}
	mut w := BoundedWriter{
		max_len: max_bytes
	}
	for mi := 0; mi < m_order.len; mi++ {
		m := snap.metrics[m_order[mi]]
		w.push_raw(mut out, '# HELP ')
		w.push_raw(mut out, m.name)
		w.push_byte(mut out, ` `)
		w.push_prom_help_escaped(mut out, m.description)
		w.push_byte(mut out, `\n`)
		w.push_raw(mut out, '# TYPE ')
		w.push_raw(mut out, m.name)
		w.push_byte(mut out, ` `)
		match m.kind {
			.counter { w.push_raw(mut out, 'counter\n') }
			.gauge { w.push_raw(mut out, 'gauge\n') }
			.histogram { w.push_raw(mut out, 'histogram\n') }
			.unset {
				return errors.new_literal(err_invalid_input, .invalid_input, 'unset metric kind')
			}
		}
		s_order := sorted_series_indices(m.series, true)
		for si := 0; si < s_order.len; si++ {
			sr := m.series[s_order[si]]
			match m.kind {
				.counter {
					w.push_raw(mut out, m.name)
					w.push_prom_labels(mut out, sr.labels, sr.overflow_bucket)
					w.push_byte(mut out, ` `)
					w.push_u64(mut out, sr.counter_val)
					w.push_byte(mut out, `\n`)
				}
				.gauge {
					w.push_raw(mut out, m.name)
					w.push_prom_labels(mut out, sr.labels, sr.overflow_bucket)
					w.push_byte(mut out, ` `)
					w.push_f64(mut out, sr.gauge_val) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
					w.push_byte(mut out, `\n`)
				}
				.histogram {
					mut cum := u64(0)
					for bi := 0; bi < m.bounds.len; bi++ {
						if bi < sr.hist_buckets.len {
							cum += sr.hist_buckets[bi]
						}
						w.push_raw(mut out, m.name)
						w.push_raw(mut out, '_bucket')
						w.push_prom_bucket_labels(mut out, sr.labels, sr.overflow_bucket,
							m.bounds[bi], false) or {
							if s_order.cap > 0 {
								unsafe { s_order.free() }
							}
							return err
						}
						w.push_byte(mut out, ` `)
						w.push_u64(mut out, cum)
						w.push_byte(mut out, `\n`)
					}
					w.push_raw(mut out, m.name)
					w.push_raw(mut out, '_bucket')
					w.push_prom_bucket_labels(mut out, sr.labels, sr.overflow_bucket,
						0.0, true) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
					w.push_byte(mut out, ` `)
					w.push_u64(mut out, sr.hist_count)
					w.push_byte(mut out, `\n`)
					w.push_raw(mut out, m.name)
					w.push_raw(mut out, '_sum')
					w.push_prom_labels(mut out, sr.labels, sr.overflow_bucket)
					w.push_byte(mut out, ` `)
					w.push_f64(mut out, sr.hist_sum) or {
						if s_order.cap > 0 {
							unsafe { s_order.free() }
						}
						return err
					}
					w.push_byte(mut out, `\n`)
					w.push_raw(mut out, m.name)
					w.push_raw(mut out, '_count')
					w.push_prom_labels(mut out, sr.labels, sr.overflow_bucket)
					w.push_byte(mut out, ` `)
					w.push_u64(mut out, sr.hist_count)
					w.push_byte(mut out, `\n`)
				}
				.unset {}
			}
		}
		if s_order.cap > 0 {
			unsafe { s_order.free() }
		}
	}
	if w.overflow {
		return errors.new_literal(err_line_too_long, .limit_exceeded, 'formatted metrics text exceeds max_bytes')
	}
}

// format_metrics_text formats snap strictly in Prometheus Text Exposition Format 0.0.4.
pub fn format_metrics_text(snap &meters.MeterSnapshot, max_bytes int) !string {
	if snap == unsafe { nil } || max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot or max_bytes')
	}
	mut out := []u8{cap: max_bytes}
	defer {
		if out.cap > 0 {
			unsafe { out.free() }
		}
	}
	format_metrics_text_into(snap, max_bytes, mut out)!
	return alloc_owned_string(out)
}

// WriterSink

pub struct WriterSinkConfig {
pub:
	writer         ByteWriterRef
	max_line_bytes int // >= 64
}

struct WriterSinkState {
mut:
	mtx           &sync.Mutex = unsafe { nil }
	alive         bool
	closed        bool
	cfg           WriterSinkConfig
	scratch       []u8
	logs_written  u64
	spans_written u64
	write_errors  u64
}

// WriterSink is a thread-safe bounded JSONL/text exporter over ByteWriterRef.
pub struct WriterSink {
mut:
	state &WriterSinkState = unsafe { nil }
}

// new_writer_sink constructs a validated WriterSink with a pre-allocated scratch buffer.
pub fn new_writer_sink(cfg WriterSinkConfig) !WriterSink {
	if !cfg.writer.is_valid() || cfg.max_line_bytes < min_writer_line_bytes {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid writer sink config')
	}
	st := &WriterSinkState{
		mtx:     sync.new_mutex()
		alive:   true
		closed:  false
		cfg:     cfg
		scratch: []u8{cap: cfg.max_line_bytes}
	}
	return WriterSink{
		state: st
	}
}

fn write_all_bytes_locked(mut st WriterSinkState, data []u8) ! {
	mut off := 0
	for off < data.len {
		n := st.cfg.writer.write(data[off..]) or {
			st.write_errors++
			return err
		}
		if n <= 0 || n > data.len - off {
			st.write_errors++
			return errors.new_literal(err_short_write, .unavailable, 'short or invalid write count')
		}
		off += n
	}
}

fn writer_log_write_cb(data voidptr, rec logs.LogRecordView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	mut st := unsafe { &WriterSinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'writer sink is closed')
	}
	format_log_jsonl_into(rec, st.cfg.max_line_bytes, mut st.scratch)!
	write_all_bytes_locked(mut st, st.scratch)!
	st.logs_written++
}

fn writer_log_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	mut st := unsafe { &WriterSinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'writer sink is closed')
	}
	st.cfg.writer.flush() or {
		st.write_errors++
		return err
	}
}

fn writer_span_write_cb(data voidptr, span traces.SpanView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	mut st := unsafe { &WriterSinkState(data) }
	if !st.alive || st.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'writer sink is closed')
	}
	format_span_jsonl_into(span, st.cfg.max_line_bytes, mut st.scratch)!
	write_all_bytes_locked(mut st, st.scratch)!
	st.spans_written++
}

fn writer_span_flush_cb(data voidptr) ! {
	writer_log_flush_cb(data)!
}

// log_sink_ref returns a LogSinkRef bound to s.
pub fn (s WriterSink) log_sink_ref() !logs.LogSinkRef {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	return logs.new_log_sink_ref(writer_log_write_cb, writer_log_flush_cb, voidptr(s.state))
}

// span_sink_ref returns a SpanSinkRef bound to s.
pub fn (s WriterSink) span_sink_ref() !traces.SpanSinkRef {
	if s.state == unsafe { nil } || !s.state.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	return traces.new_span_sink_ref(writer_span_write_cb, writer_span_flush_cb, voidptr(s.state))
}

// write_metrics_jsonl formats and writes snap as JSONL atomically within max_bytes.
pub fn (s WriterSink) write_metrics_jsonl(snap &meters.MeterSnapshot, max_bytes int) ! {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	if snap == unsafe { nil } || max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot or max_bytes')
	}
	mut st := unsafe { &WriterSinkState(s.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'writer sink is closed')
	}
	mut buf := []u8{cap: max_bytes}
	defer {
		if buf.cap > 0 {
			unsafe { buf.free() }
		}
	}
	format_metrics_jsonl_into(snap, max_bytes, mut buf)!
	write_all_bytes_locked(mut st, buf)!
}

// write_metrics_text formats and writes snap in Prometheus 0.0.4 text format within max_bytes.
pub fn (s WriterSink) write_metrics_text(snap &meters.MeterSnapshot, max_bytes int) ! {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized writer sink')
	}
	if snap == unsafe { nil } || max_bytes <= 0 {
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid snapshot or max_bytes')
	}
	mut st := unsafe { &WriterSinkState(s.state) }
	st.mtx.lock()
	defer {
		st.mtx.unlock()
	}
	if !st.alive {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed writer sink')
	}
	if st.closed {
		return errors.new_literal(err_closed, .closed, 'writer sink is closed')
	}
	mut buf := []u8{cap: max_bytes}
	defer {
		if buf.cap > 0 {
			unsafe { buf.free() }
		}
	}
	format_metrics_text_into(snap, max_bytes, mut buf)!
	write_all_bytes_locked(mut st, buf)!
}

// flush flushes the underlying ByteWriterRef.
pub fn (s WriterSink) flush() ! {
	writer_log_flush_cb(voidptr(s.state))!
}

// stats returns a synchronized snapshot of WriterSink counters.
pub fn (s WriterSink) stats() SinkStats {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return SinkStats{}
	}
	mut st := unsafe { &WriterSinkState(s.state) }
	st.mtx.lock()
	res := SinkStats{
		logs_written:  st.logs_written
		spans_written: st.spans_written
		write_errors:  st.write_errors
	}
	st.mtx.unlock()
	return res
}

// is_closed reports whether s is closed or uninitialized.
pub fn (s WriterSink) is_closed() bool {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return true
	}
	mut st := unsafe { &WriterSinkState(s.state) }
	st.mtx.lock()
	c := st.closed
	st.mtx.unlock()
	return c
}

// close monotonically closes s (idempotent).
pub fn (mut s WriterSink) close() {
	if s.state == unsafe { nil } || !s.state.alive || s.state.mtx == unsafe { nil } {
		return
	}
	mut st := s.state
	st.mtx.lock()
	st.closed = true
	st.mtx.unlock()
}

// destroy frees s's scratch buffer and heap state idempotently.
pub fn (mut s WriterSink) destroy() {
	if s.state == unsafe { nil } {
		return
	}
	mut st := s.state
	s.state = unsafe { nil }
	st.alive = false
	if st.scratch.cap > 0 {
		unsafe { st.scratch.free() }
	}
	st.scratch = []u8{}
	if st.mtx != unsafe { nil } {
		st.mtx.destroy()
		unsafe { free(st.mtx) }
		st.mtx = unsafe { nil }
	}
	unsafe { free(st) }
}

// Fanout sinks

pub struct FanoutConfig {
pub:
	error_policy FanoutErrorPolicy
}

struct LogFanoutState {
mut:
	alive        u64
	closed       u64
	error_policy FanoutErrorPolicy
	targets      []logs.LogSinkRef
	logs_written u64
	write_errors u64
}

// LogFanoutSink dispatches logs across an immutable target list with zero locks held.
pub struct LogFanoutSink {
mut:
	state &LogFanoutState = unsafe { nil }
}

// new_log_fanout_sink constructs a validated LogFanoutSink cloning targets once.
pub fn new_log_fanout_sink(cfg FanoutConfig, targets []logs.LogSinkRef) !LogFanoutSink {
	if cfg.error_policy == .unset || targets.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid log fanout config or empty targets')
	}
	for i := 0; i < targets.len; i++ {
		if !targets[i].is_valid() {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid log fanout target')
		}
	}
	mut cloned := []logs.LogSinkRef{cap: targets.len}
	for i := 0; i < targets.len; i++ {
		cloned << targets[i]
	}
	st := &LogFanoutState{
		alive:        1
		closed:       0
		error_policy: cfg.error_policy
		targets:      cloned
	}
	return LogFanoutSink{
		state: st
	}
}

fn log_fanout_write_cb(data voidptr, rec logs.LogRecordView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized log fanout sink')
	}
	mut st := unsafe { &LogFanoutState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed log fanout sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'log fanout sink is closed')
	}
	if st.error_policy == .fail_fast {
		for i := 0; i < st.targets.len; i++ {
			st.targets[i].write(rec) or {
				stdatomic.add_u64(&st.write_errors, 1)
				return err
			}
		}
		stdatomic.add_u64(&st.logs_written, 1)
		return
	}
	mut any_failed := false
	for i := 0; i < st.targets.len; i++ {
		st.targets[i].write(rec) or {
			errors.destroy_error(err)
			stdatomic.add_u64(&st.write_errors, 1)
			any_failed = true
		}
	}
	if any_failed {
		return errors.new_literal(err_fanout_partial, .unavailable, 'fanout partial failure')
	}
	stdatomic.add_u64(&st.logs_written, 1)
}

fn log_fanout_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized log fanout sink')
	}
	mut st := unsafe { &LogFanoutState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed log fanout sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'log fanout sink is closed')
	}
	if st.error_policy == .fail_fast {
		for i := 0; i < st.targets.len; i++ {
			st.targets[i].flush() or {
				stdatomic.add_u64(&st.write_errors, 1)
				return err
			}
		}
		return
	}
	mut any_failed := false
	for i := 0; i < st.targets.len; i++ {
		st.targets[i].flush() or {
			errors.destroy_error(err)
			stdatomic.add_u64(&st.write_errors, 1)
			any_failed = true
		}
	}
	if any_failed {
		return errors.new_literal(err_fanout_partial, .unavailable, 'fanout flush partial failure')
	}
}

// log_sink_ref returns a LogSinkRef bound to f.
pub fn (f LogFanoutSink) log_sink_ref() !logs.LogSinkRef {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized log fanout sink')
	}
	return logs.new_log_sink_ref(log_fanout_write_cb, log_fanout_flush_cb, voidptr(f.state))
}

// target_count returns the immutable target count of f.
pub fn (f LogFanoutSink) target_count() int {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return 0
	}
	return f.state.targets.len
}

// stats returns an atomic snapshot of LogFanoutSink counters.
pub fn (f LogFanoutSink) stats() SinkStats {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return SinkStats{}
	}
	return SinkStats{
		logs_written: stdatomic.load_u64(&f.state.logs_written)
		write_errors: stdatomic.load_u64(&f.state.write_errors)
	}
}

// is_closed reports whether f is closed or uninitialized.
pub fn (f LogFanoutSink) is_closed() bool {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return true
	}
	return stdatomic.load_u64(&f.state.closed) != 0
}

// flush flushes all fanout targets according to error_policy.
pub fn (f LogFanoutSink) flush() ! {
	log_fanout_flush_cb(voidptr(f.state))!
}

// close monotonically closes f (idempotent).
pub fn (mut f LogFanoutSink) close() {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return
	}
	stdatomic.store_u64(&f.state.closed, 1)
}

// destroy frees f's target list and heap state idempotently.
pub fn (mut f LogFanoutSink) destroy() {
	if f.state == unsafe { nil } {
		return
	}
	mut st := f.state
	f.state = unsafe { nil }
	stdatomic.store_u64(&st.alive, 0)
	if st.targets.cap > 0 {
		unsafe { st.targets.free() }
	}
	st.targets = []logs.LogSinkRef{}
	unsafe { free(st) }
}

struct SpanFanoutState {
mut:
	alive         u64
	closed        u64
	error_policy  FanoutErrorPolicy
	targets       []traces.SpanSinkRef
	spans_written u64
	write_errors  u64
}

// SpanFanoutSink dispatches spans across an immutable target list with zero locks held.
pub struct SpanFanoutSink {
mut:
	state &SpanFanoutState = unsafe { nil }
}

// new_span_fanout_sink constructs a validated SpanFanoutSink cloning targets once.
pub fn new_span_fanout_sink(cfg FanoutConfig, targets []traces.SpanSinkRef) !SpanFanoutSink {
	if cfg.error_policy == .unset || targets.len == 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid span fanout config or empty targets')
	}
	for i := 0; i < targets.len; i++ {
		if !targets[i].is_valid() {
			return errors.new_literal(err_invalid_config, .invalid_input, 'invalid span fanout target')
		}
	}
	mut cloned := []traces.SpanSinkRef{cap: targets.len}
	for i := 0; i < targets.len; i++ {
		cloned << targets[i]
	}
	st := &SpanFanoutState{
		alive:        1
		closed:       0
		error_policy: cfg.error_policy
		targets:      cloned
	}
	return SpanFanoutSink{
		state: st
	}
}

fn span_fanout_write_cb(data voidptr, span traces.SpanView) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span fanout sink')
	}
	mut st := unsafe { &SpanFanoutState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed span fanout sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'span fanout sink is closed')
	}
	if st.error_policy == .fail_fast {
		for i := 0; i < st.targets.len; i++ {
			st.targets[i].write(span) or {
				stdatomic.add_u64(&st.write_errors, 1)
				return err
			}
		}
		stdatomic.add_u64(&st.spans_written, 1)
		return
	}
	mut any_failed := false
	for i := 0; i < st.targets.len; i++ {
		st.targets[i].write(span) or {
			errors.destroy_error(err)
			stdatomic.add_u64(&st.write_errors, 1)
			any_failed = true
		}
	}
	if any_failed {
		return errors.new_literal(err_fanout_partial, .unavailable, 'fanout partial failure')
	}
	stdatomic.add_u64(&st.spans_written, 1)
}

fn span_fanout_flush_cb(data voidptr) ! {
	if data == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span fanout sink')
	}
	mut st := unsafe { &SpanFanoutState(data) }
	if stdatomic.load_u64(&st.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'destroyed span fanout sink')
	}
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'span fanout sink is closed')
	}
	if st.error_policy == .fail_fast {
		for i := 0; i < st.targets.len; i++ {
			st.targets[i].flush() or {
				stdatomic.add_u64(&st.write_errors, 1)
				return err
			}
		}
		return
	}
	mut any_failed := false
	for i := 0; i < st.targets.len; i++ {
		st.targets[i].flush() or {
			errors.destroy_error(err)
			stdatomic.add_u64(&st.write_errors, 1)
			any_failed = true
		}
	}
	if any_failed {
		return errors.new_literal(err_fanout_partial, .unavailable, 'fanout flush partial failure')
	}
}

// span_sink_ref returns a SpanSinkRef bound to f.
pub fn (f SpanFanoutSink) span_sink_ref() !traces.SpanSinkRef {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized span fanout sink')
	}
	return traces.new_span_sink_ref(span_fanout_write_cb, span_fanout_flush_cb, voidptr(f.state))
}

// target_count returns the immutable target count of f.
pub fn (f SpanFanoutSink) target_count() int {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return 0
	}
	return f.state.targets.len
}

// stats returns an atomic snapshot of SpanFanoutSink counters.
pub fn (f SpanFanoutSink) stats() SinkStats {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return SinkStats{}
	}
	return SinkStats{
		spans_written: stdatomic.load_u64(&f.state.spans_written)
		write_errors:  stdatomic.load_u64(&f.state.write_errors)
	}
}

// is_closed reports whether f is closed or uninitialized.
pub fn (f SpanFanoutSink) is_closed() bool {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return true
	}
	return stdatomic.load_u64(&f.state.closed) != 0
}

// flush flushes all fanout targets according to error_policy.
pub fn (f SpanFanoutSink) flush() ! {
	span_fanout_flush_cb(voidptr(f.state))!
}

// close monotonically closes f (idempotent).
pub fn (mut f SpanFanoutSink) close() {
	if f.state == unsafe { nil } || stdatomic.load_u64(&f.state.alive) == 0 {
		return
	}
	stdatomic.store_u64(&f.state.closed, 1)
}

// destroy frees f's target list and heap state idempotently.
pub fn (mut f SpanFanoutSink) destroy() {
	if f.state == unsafe { nil } {
		return
	}
	mut st := f.state
	f.state = unsafe { nil }
	stdatomic.store_u64(&st.alive, 0)
	if st.targets.cap > 0 {
		unsafe { st.targets.free() }
	}
	st.targets = []traces.SpanSinkRef{}
	unsafe { free(st) }
}
