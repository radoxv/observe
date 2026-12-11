// Module logs provides bounded, thread-safe, fail-closed structured logging
// with explicit level filtering, mandatory Redactor sanitization, optional
// W3C TraceContext correlation, deterministic clock injection, and
// zero-boxing LogSinkRef delivery.
module logs

import base.clock as bclock
import base.errors
import observe
import sync
import sync.stdatomic

pub const err_invalid_config = 40101
pub const err_uninitialized = 40102
pub const err_closed = 40103
pub const err_invalid_level = 40104
pub const err_invalid_sink = 40105
pub const err_limit_exceeded = 40106
pub const err_invalid_input = 40107

pub enum Level {
	unset = 0
	trace = 1
	debug = 2
	info  = 3
	warn  = 4
	err   = 5
	fatal = 6
}

// level_name returns the canonical uppercase string representation of l.
pub fn level_name(l Level) string {
	return match l {
		.unset { 'UNSET' }
		.trace { 'TRACE' }
		.debug { 'DEBUG' }
		.info { 'INFO' }
		.warn { 'WARN' }
		.err { 'ERROR' }
		.fatal { 'FATAL' }
	}
}

fn ascii_eq_ci(a string, b string) bool {
	if a.len != b.len {
		return false
	}
	for i := 0; i < a.len; i++ {
		mut ca := a[i]
		mut cb := b[i]
		if ca >= `A` && ca <= `Z` {
			ca += 32
		}
		if cb >= `A` && cb <= `Z` {
			cb += 32
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// parse_level parses an ASCII case-insensitive log level string.
pub fn parse_level(s string) !Level {
	if ascii_eq_ci(s, 'trace') {
		return .trace
	}
	if ascii_eq_ci(s, 'debug') {
		return .debug
	}
	if ascii_eq_ci(s, 'info') {
		return .info
	}
	if ascii_eq_ci(s, 'warn') {
		return .warn
	}
	if ascii_eq_ci(s, 'err') || ascii_eq_ci(s, 'error') {
		return .err
	}
	if ascii_eq_ci(s, 'fatal') {
		return .fatal
	}
	return errors.new_literal(err_invalid_level, .invalid_input, 'invalid log level')
}

pub type LogWriteFn = fn (voidptr, LogRecordView) !

pub type LogFlushFn = fn (voidptr) !

// LogSinkRef is a zero-allocation borrowed callback handle for log delivery.
// Caller must keep user_data alive until all referencing Loggers are destroyed.
pub struct LogSinkRef {
	write_fn  LogWriteFn = unsafe { nil }
	flush_fn  LogFlushFn = unsafe { nil }
	user_data voidptr
}

// new_log_sink_ref constructs a validated LogSinkRef, rejecting nil write_fn.
pub fn new_log_sink_ref(write_fn LogWriteFn, flush_fn LogFlushFn, user_data voidptr) !LogSinkRef {
	if write_fn == unsafe { nil } {
		return errors.new_literal(err_invalid_sink, .invalid_input, 'nil log write callback')
	}
	return LogSinkRef{
		write_fn:  write_fn
		flush_fn:  flush_fn
		user_data: user_data
	}
}

// is_valid reports whether s is initialized with a non-nil write callback.
pub fn (s LogSinkRef) is_valid() bool {
	return s.write_fn != unsafe { nil }
}

// write delivers rec to the underlying sink callback.
pub fn (s LogSinkRef) write(rec LogRecordView) ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized log sink ref')
	}
	return s.write_fn(s.user_data, rec)
}

// flush flushes the underlying sink if a flush callback was provided.
pub fn (s LogSinkRef) flush() ! {
	if !s.is_valid() {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized log sink ref')
	}
	if s.flush_fn == unsafe { nil } {
		return
	}
	return s.flush_fn(s.user_data)
}

// LogRecordView is a non-owning read-only view of a structured log record.
pub struct LogRecordView {
pub:
	timestamp        bclock.Timestamp
	level            Level
	target           string
	message          string
	message_redacted bool
	has_trace        bool
	trace_ctx        observe.TraceContext
	attrs            []observe.AttrView
}

// LogRecord is a single-owner heap-backed copy of a log record.
// Call destroy() idempotently under -gc none.
pub struct LogRecord {
mut:
	timestamp        bclock.Timestamp
	level            Level
	target           string
	message          string
	message_redacted bool
	has_trace        bool
	trace_ctx        observe.TraceContext
	attr_views       []observe.AttrView
}

fn clone_string_safe(s string) string {
	if s == '' {
		return ''
	}
	return s.clone()
}

// record_from_view clones v into a single-owner LogRecord with prebuilt AttrViews.
pub fn record_from_view(v LogRecordView) LogRecord {
	mut views := []observe.AttrView{cap: v.attrs.len}
	for i := 0; i < v.attrs.len; i++ {
		av := v.attrs[i]
		views << observe.AttrView{
			key:       clone_string_safe(av.key)
			kind:      av.kind
			str_val:   clone_string_safe(av.str_val)
			int_val:   av.int_val
			uint_val:  av.uint_val
			float_val: av.float_val
			bool_val:  av.bool_val
		}
	}
	return LogRecord{
		timestamp:        v.timestamp
		level:            v.level
		target:           clone_string_safe(v.target)
		message:          clone_string_safe(v.message)
		message_redacted: v.message_redacted
		has_trace:        v.has_trace
		trace_ctx:        v.trace_ctx
		attr_views:       views
	}
}

// view returns an O(1), zero-allocation LogRecordView valid while r lives.
pub fn (r LogRecord) view() LogRecordView {
	return LogRecordView{
		timestamp:        r.timestamp
		level:            r.level
		target:           r.target
		message:          r.message
		message_redacted: r.message_redacted
		has_trace:        r.has_trace
		trace_ctx:        r.trace_ctx
		attrs:            r.attr_views
	}
}

// clone returns an independent owned copy of r.
pub fn (r LogRecord) clone() LogRecord {
	v := r.view()
	return record_from_view(v)
}

// destroy releases r's owned strings and slices idempotently.
pub fn (mut r LogRecord) destroy() {
	if r.target.len > 0 {
		unsafe { r.target.free() }
	}
	if r.message.len > 0 {
		unsafe { r.message.free() }
	}
	for i := 0; i < r.attr_views.len; i++ {
		if r.attr_views[i].key.len > 0 {
			unsafe { r.attr_views[i].key.free() }
		}
		if r.attr_views[i].str_val.len > 0 {
			unsafe { r.attr_views[i].str_val.free() }
		}
	}
	if r.attr_views.cap > 0 {
		unsafe { r.attr_views.free() }
	}
	r.target = ''
	r.message = ''
	r.attr_views = []observe.AttrView{}
	r.level = .unset
	r.message_redacted = false
	r.has_trace = false
	r.trace_ctx = observe.TraceContext{}
	r.timestamp = bclock.Timestamp{}
}

// LoggerConfig configures a bounded, thread-safe Logger.
pub struct LoggerConfig {
pub:
	target            string
	min_level         Level
	max_attrs         int
	max_message_bytes int
	overflow          observe.OverflowAction
	redactor          observe.RedactorRef
	clock             observe.ClockRef
	sink              LogSinkRef
}

// LoggerStats holds atomic emission and error counters for a Logger.
pub struct LoggerStats {
pub:
	emitted           u64
	filtered          u64
	rejected          u64
	sink_errors       u64
	flush_errors      u64
	redacted_fields   u64
	truncated_records u64
}

struct LoggerState {
mut:
	ref_mtx           &sync.Mutex = unsafe { nil }
	ref_count         int
	closed            u64
	target            string
	min_level         Level
	max_attrs         int
	max_message_bytes int
	overflow          observe.OverflowAction
	redactor          observe.RedactorRef
	clock             observe.ClockRef
	sink              LogSinkRef
	bound_attrs       []observe.Attr
	bound_views       []observe.AttrView
	emitted           u64
	filtered          u64
	rejected          u64
	sink_errors       u64
	flush_errors      u64
	redacted_fields   u64
	truncated_records u64
}

// Logger is a ref-counted handle to thread-safe structured logging state.
// Call destroy() idempotently on every owned handle under -gc none.
pub struct Logger {
mut:
	state &LoggerState = unsafe { nil }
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

fn map_observe_error(err IError) IError {
	code := errors.code_of(err)
	errors.destroy_error(err)
	if code == observe.err_limit_exceeded {
		return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'attribute or message limit exceeded')
	}
	return errors.new_literal(err_invalid_input, .invalid_input, 'invalid attribute or message input')
}

// new_logger constructs a validated Logger with no global state.
pub fn new_logger(cfg LoggerConfig) !Logger {
	if cfg.target == '' || cfg.target.len > 128 || !observe.is_valid_utf8(cfg.target)
		|| has_control_bytes(cfg.target) {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid logger target')
	}
	if cfg.min_level == .unset || cfg.overflow == .unset {
		return errors.new_literal(err_invalid_config, .invalid_input, 'unset min_level or overflow action')
	}
	if cfg.max_attrs <= 0 || cfg.max_message_bytes <= 0 {
		return errors.new_literal(err_invalid_config, .invalid_input, 'non-positive logger capacity')
	}
	if !cfg.redactor.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid redactor ref')
	}
	if cfg.max_message_bytes < cfg.redactor.replacement().len
		|| cfg.max_message_bytes > cfg.redactor.max_input_bytes() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid max_message_bytes for redactor')
	}
	if !cfg.clock.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid clock ref')
	}
	if !cfg.sink.is_valid() {
		return errors.new_literal(err_invalid_config, .invalid_input, 'invalid log sink ref')
	}
	st := &LoggerState{
		ref_mtx:           sync.new_mutex()
		ref_count:         1
		closed:            0
		target:            cfg.target.clone()
		min_level:         cfg.min_level
		max_attrs:         cfg.max_attrs
		max_message_bytes: cfg.max_message_bytes
		overflow:          cfg.overflow
		redactor:          cfg.redactor
		clock:             cfg.clock
		sink:              cfg.sink
		bound_attrs:       []observe.Attr{}
		bound_views:       []observe.AttrView{}
	}
	return Logger{
		state: st
	}
}

// clone_handle returns a new ref-counted handle sharing l's state for multi-thread emission.
pub fn (l Logger) clone_handle() !Logger {
	if l.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized logger')
	}
	mut st := unsafe { &LoggerState(l.state) }
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'logger is closed')
	}
	st.ref_mtx.lock()
	if st.ref_count <= 0 {
		st.ref_mtx.unlock()
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized logger')
	}
	st.ref_count++
	st.ref_mtx.unlock()
	return Logger{
		state: st
	}
}

fn clone_attr_elem(a observe.Attr) observe.Attr {
	return a.clone()
}

// with_attrs allocates an independent child Logger with merged sanitized bound attributes.
// Child has its own closed flag and LoggerStats; parent is never mutated.
pub fn (l Logger) with_attrs(bound []observe.AttrView) !Logger {
	if l.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized logger')
	}
	st := l.state
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'logger is closed')
	}
	mut take_n := bound.len
	if st.bound_attrs.len + bound.len > st.max_attrs {
		if st.overflow == .reject {
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'bound attributes exceed max_attrs')
		}
		take_n = st.max_attrs - st.bound_attrs.len
		if take_n < 0 {
			take_n = 0
		}
	}
	total_cap := st.bound_attrs.len + take_n
	mut new_bound := []observe.Attr{cap: total_cap}
	mut new_views := []observe.AttrView{cap: total_cap}
	mut ok := false
	defer {
		if !ok {
			observe.destroy_attrs(mut new_bound)
			if new_views.cap > 0 {
				unsafe { new_views.free() }
			}
		}
	}
	for i := 0; i < st.bound_attrs.len; i++ {
		c := clone_attr_elem(st.bound_attrs[i])
		new_bound << c
		new_views << c.view()
	}
	for i := 0; i < take_n; i++ {
		san := st.redactor.sanitize_attr(bound[i]) or { return map_observe_error(err) }
		new_bound << san
		new_views << san.view()
	}
	child_st := &LoggerState{
		ref_mtx:           sync.new_mutex()
		ref_count:         1
		closed:            0
		target:            clone_string_safe(st.target)
		min_level:         st.min_level
		max_attrs:         st.max_attrs
		max_message_bytes: st.max_message_bytes
		overflow:          st.overflow
		redactor:          st.redactor
		clock:             st.clock
		sink:              st.sink
		bound_attrs:       new_bound
		bound_views:       new_views
	}
	ok = true
	return Logger{
		state: child_st
	}
}

fn (l Logger) emit_internal(level Level, has_trace bool, tc observe.TraceContext, message string, attrs []observe.AttrView) ! {
	if l.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized logger')
	}
	mut st := unsafe { &LoggerState(l.state) }
	if stdatomic.load_u64(&st.closed) != 0 {
		stdatomic.add_u64(&st.rejected, 1)
		return errors.new_literal(err_closed, .closed, 'logger is closed')
	}
	if level == .unset {
		stdatomic.add_u64(&st.rejected, 1)
		return errors.new_literal(err_invalid_level, .invalid_input, 'unset log level')
	}
	if int(level) < int(st.min_level) {
		stdatomic.add_u64(&st.filtered, 1)
		return
	}
	if has_trace && !tc.is_valid() {
		stdatomic.add_u64(&st.rejected, 1)
		return errors.new_literal(err_invalid_input, .invalid_input, 'invalid trace context')
	}
	mut take_attrs := attrs.len
	mut truncated := false
	if st.bound_attrs.len + attrs.len > st.max_attrs {
		if st.overflow == .reject {
			stdatomic.add_u64(&st.rejected, 1)
			return errors.new_literal(err_limit_exceeded, .limit_exceeded, 'attributes exceed max_attrs')
		}
		take_attrs = st.max_attrs - st.bound_attrs.len
		if take_attrs < 0 {
			take_attrs = 0
		}
		truncated = true
	}
	san_msg, msg_redacted := st.redactor.sanitize_text(message, st.max_message_bytes, st.overflow) or {
		stdatomic.add_u64(&st.rejected, 1)
		return map_observe_error(err)
	}
	defer {
		if san_msg.len > 0 {
			unsafe { san_msg.free() }
		}
	}
	if !msg_redacted && message.len > st.max_message_bytes {
		truncated = true
	}
	mut san_attrs := []observe.Attr{cap: take_attrs}
	total_views := st.bound_views.len + take_attrs
	mut all_views := []observe.AttrView{cap: total_views}
	defer {
		observe.destroy_attrs(mut san_attrs)
		if all_views.cap > 0 {
			unsafe { all_views.free() }
		}
	}
	for i := 0; i < st.bound_views.len; i++ {
		all_views << st.bound_views[i]
	}
	mut redacted_count := u64(0)
	if msg_redacted {
		redacted_count++
	}
	for i := 0; i < st.bound_attrs.len; i++ {
		if st.bound_attrs[i].is_redacted() {
			redacted_count++
		}
	}
	max_val_bytes := st.redactor.max_value_bytes()
	for i := 0; i < take_attrs; i++ {
		a := st.redactor.sanitize_attr(attrs[i]) or {
			stdatomic.add_u64(&st.rejected, 1)
			return map_observe_error(err)
		}
		if a.is_redacted() {
			redacted_count++
		} else if attrs[i].kind == .str_val && attrs[i].str_val.len > max_val_bytes {
			truncated = true
		}
		san_attrs << a
		all_views << a.view()
	}
	ts := st.clock.now_wall() or {
		stdatomic.add_u64(&st.rejected, 1)
		return err
	}
	rec := LogRecordView{
		timestamp:        ts
		level:            level
		target:           st.target
		message:          san_msg
		message_redacted: msg_redacted
		has_trace:        has_trace
		trace_ctx:        tc
		attrs:            all_views
	}
	st.sink.write(rec) or {
		stdatomic.add_u64(&st.sink_errors, 1)
		return err
	}
	stdatomic.add_u64(&st.emitted, 1)
	if redacted_count > 0 {
		stdatomic.fetch_add_u64(&st.redacted_fields, redacted_count)
	}
	if truncated {
		stdatomic.add_u64(&st.truncated_records, 1)
	}
}

// emit validates, sanitizes, timestamps, and writes a structured log record.
pub fn (l Logger) emit(level Level, message string, attrs []observe.AttrView) ! {
	return l.emit_internal(level, false, observe.TraceContext{}, message, attrs)
}

// emit_with_trace validates tc and emits a trace-correlated structured log record.
pub fn (l Logger) emit_with_trace(level Level, tc observe.TraceContext, message string, attrs []observe.AttrView) ! {
	return l.emit_internal(level, true, tc, message, attrs)
}

// trace emits a .trace level log record.
pub fn (l Logger) trace(message string, attrs []observe.AttrView) ! {
	return l.emit_internal(.trace, false, observe.TraceContext{}, message, attrs)
}

// debug emits a .debug level log record.
pub fn (l Logger) debug(message string, attrs []observe.AttrView) ! {
	return l.emit_internal(.debug, false, observe.TraceContext{}, message, attrs)
}

// info emits a .info level log record.
pub fn (l Logger) info(message string, attrs []observe.AttrView) ! {
	return l.emit_internal(.info, false, observe.TraceContext{}, message, attrs)
}

// warn emits a .warn level log record.
pub fn (l Logger) warn(message string, attrs []observe.AttrView) ! {
	return l.emit_internal(.warn, false, observe.TraceContext{}, message, attrs)
}

// err emits a .err level log record.
pub fn (l Logger) err(message string, attrs []observe.AttrView) ! {
	return l.emit_internal(.err, false, observe.TraceContext{}, message, attrs)
}

// fatal emits a .fatal level log record.
pub fn (l Logger) fatal(message string, attrs []observe.AttrView) ! {
	return l.emit_internal(.fatal, false, observe.TraceContext{}, message, attrs)
}

// flush flushes the underlying sink without holding any Logger mutex.
pub fn (l Logger) flush() ! {
	if l.state == unsafe { nil } {
		return errors.new_literal(err_uninitialized, .invalid_input, 'uninitialized logger')
	}
	mut st := unsafe { &LoggerState(l.state) }
	if stdatomic.load_u64(&st.closed) != 0 {
		return errors.new_literal(err_closed, .closed, 'logger is closed')
	}
	st.sink.flush() or {
		stdatomic.add_u64(&st.flush_errors, 1)
		return err
	}
}

// stats returns an atomic snapshot of LoggerStats.
pub fn (l Logger) stats() LoggerStats {
	if l.state == unsafe { nil } {
		return LoggerStats{}
	}
	st := l.state
	return LoggerStats{
		emitted:           stdatomic.load_u64(&st.emitted)
		filtered:          stdatomic.load_u64(&st.filtered)
		rejected:          stdatomic.load_u64(&st.rejected)
		sink_errors:       stdatomic.load_u64(&st.sink_errors)
		flush_errors:      stdatomic.load_u64(&st.flush_errors)
		redacted_fields:   stdatomic.load_u64(&st.redacted_fields)
		truncated_records: stdatomic.load_u64(&st.truncated_records)
	}
}

// is_closed reports whether l has been closed (or is uninitialized).
pub fn (l Logger) is_closed() bool {
	if l.state == unsafe { nil } {
		return true
	}
	return stdatomic.load_u64(&l.state.closed) != 0
}

// close monotonically closes l as an admission boundary (idempotent).
pub fn (mut l Logger) close() {
	if l.state == unsafe { nil } {
		return
	}
	stdatomic.store_u64(&l.state.closed, 1)
}

// destroy decrements the handle ref-count and frees shared state when ref_count == 0 (idempotent).
pub fn (mut l Logger) destroy() {
	if l.state == unsafe { nil } {
		return
	}
	mut st := l.state
	l.state = unsafe { nil }
	st.ref_mtx.lock()
	st.ref_count--
	should_free := st.ref_count == 0
	st.ref_mtx.unlock()
	if should_free {
		st.ref_mtx.destroy()
		unsafe { free(st.ref_mtx) }
		st.ref_mtx = unsafe { nil }
		if st.target.len > 0 {
			unsafe { st.target.free() }
		}
		observe.destroy_attrs(mut st.bound_attrs)
		if st.bound_views.cap > 0 {
			unsafe { st.bound_views.free() }
		}
		unsafe { free(st) }
	}
}
