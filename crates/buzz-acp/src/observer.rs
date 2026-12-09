//! In-process observer bus for ACP session activity.
//!
//! This is intentionally process-local infrastructure: it lets the harness
//! collect raw ACP JSON-RPC activity and publish owner-scoped encrypted relay
//! frames without exposing a local HTTP port.

use std::{
    borrow::Cow,
    collections::VecDeque,
    io::Write,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};

use buzz_core::observer::OBSERVER_MAX_PLAINTEXT_LEN;
use serde::Serialize;
use tokio::sync::broadcast;

const OBSERVER_BUFFER_CAP: usize = 1_000;

/// Soft pre-flush threshold shared with [`super::ObserverChunkCoalescer`]: one
/// chunk's `content.text` must stay under this before coalescing.
pub(crate) const OBSERVER_CHUNK_MAX_TEXT_BYTES: usize = 60_000;

/// Max retained length for variable envelope string fields after stub fallback.
const MAX_METADATA_FIELD_BYTES: usize = 256;

/// Max `messageId` string retained in chunk-preserving stubs (non-strings dropped).
const MAX_STUB_MESSAGE_ID_BYTES: usize = 128;

/// Path to the streaming chunk body protected from schema elision markers at emit.
const CHUNK_TEXT_JSON_PATH: &[&str] = &["params", "update", "content", "text"];

/// Upper bound on leaf-elision passes before stub fallback.
const MAX_TRIM_PASSES: usize = 64;

/// Conservative serialized size for the observer frame envelope excluding payload text.
const OBSERVER_EVENT_ENVELOPE_UPPER: usize = 512;

/// Minimum chunk text retained before falling back to a generic elided stub.
const MIN_CHUNK_STUB_TEXT_BYTES: usize = 256;

/// Leaves elided per pass before a single serialized-length check.
const LEAVES_PER_TRIM_PASS: usize = 32;

struct TrimOptions {
    /// When true, skip `serialized_len` only if a conservative upper bound fits.
    allow_cheap_gate: bool,
    /// When true, prefer leaving `content.text` untouched until other leaves fail.
    protect_chunk_text: bool,
}

/// Best-effort metadata attached to observer events.
#[derive(Clone, Debug, Default)]
pub struct ObserverContext {
    /// Buzz channel UUID for the current turn, when channel-scoped.
    pub channel_id: Option<String>,
    /// ACP session ID associated with the current turn, once known.
    pub session_id: Option<String>,
    /// Local UUID for one prompt turn.
    pub turn_id: Option<String>,
    /// RFC3339 timestamp at which the current turn began, when known.
    pub started_at: Option<String>,
}

/// Handle used by the harness to publish local observer events.
#[derive(Clone)]
pub struct ObserverHandle {
    inner: Arc<ObserverInner>,
}

struct ObserverInner {
    tx: broadcast::Sender<ObserverEvent>,
    buffer: Mutex<VecDeque<ObserverEvent>>,
    seq: AtomicU64,
}

fn new_observer_handle() -> ObserverHandle {
    let (tx, _) = broadcast::channel(OBSERVER_BUFFER_CAP);
    ObserverHandle {
        inner: Arc::new(ObserverInner {
            tx,
            buffer: Mutex::new(VecDeque::with_capacity(OBSERVER_BUFFER_CAP)),
            seq: AtomicU64::new(1),
        }),
    }
}

/// Event delivered through the in-process observer bus.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserverEvent {
    /// Monotonic process-local sequence number.
    pub seq: u64,
    /// RFC3339 UTC timestamp.
    pub timestamp: String,
    /// Observer event kind, for example `acp_read` or `turn_started`.
    pub kind: String,
    /// Pool slot index for the agent process that emitted the event.
    pub agent_index: Option<usize>,
    /// Buzz channel UUID for channel-scoped events.
    pub channel_id: Option<String>,
    /// ACP session ID when known.
    pub session_id: Option<String>,
    /// Local UUID for one prompt turn.
    pub turn_id: Option<String>,
    /// RFC3339 timestamp at which the current turn began, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// Raw or semantic event payload.
    pub payload: serde_json::Value,
}

impl ObserverHandle {
    /// Create an in-process observer feed.
    pub fn in_process() -> Self {
        new_observer_handle()
    }

    /// Subscribe to live observer events.
    pub fn subscribe(&self) -> broadcast::Receiver<ObserverEvent> {
        self.inner.tx.subscribe()
    }

    /// Return the current replay buffer.
    pub fn snapshot(&self) -> Vec<ObserverEvent> {
        match self.inner.buffer.lock() {
            Ok(buffer) => buffer.iter().cloned().collect(),
            Err(error) => {
                tracing::warn!(target: "observer", "observer replay buffer lock poisoned: {error}");
                Vec::new()
            }
        }
    }

    /// Emit a local observer event.
    pub fn emit(
        &self,
        kind: impl Into<String>,
        agent_index: Option<usize>,
        context: &ObserverContext,
        payload: serde_json::Value,
    ) {
        let mut event = ObserverEvent {
            seq: self.inner.seq.fetch_add(1, Ordering::Relaxed),
            timestamp: chrono::Utc::now().to_rfc3339(),
            kind: kind.into(),
            agent_index,
            channel_id: context.channel_id.clone(),
            session_id: context.session_id.clone(),
            turn_id: context.turn_id.clone(),
            started_at: context.started_at.clone(),
            payload,
        };
        // Bound in-process copies before replay/broadcast. Chunk streams skip
        // elision markers (coalescer merges raw text); other frames share the
        // publisher's schema-preserving leaf trim with a cheap size gate.
        fit_observer_event_at_emit(&mut event);

        match self.inner.buffer.lock() {
            Ok(mut buffer) => {
                if buffer.len() >= OBSERVER_BUFFER_CAP {
                    buffer.pop_front();
                }
                buffer.push_back(event.clone());
            }
            Err(error) => {
                tracing::warn!(target: "observer", "observer replay buffer lock poisoned: {error}");
            }
        }

        let _ = self.inner.tx.send(event);
    }
}

/// Bytes of head and tail to retain from an elided string leaf.
pub(crate) const OBSERVER_LEAF_RETAIN_BYTES: usize = 3_000;

fn fit_observer_event_at_emit(event: &mut ObserverEvent) {
    let is_chunk = payload_is_coalescable_chunk(&event.payload);
    if is_chunk {
        hard_cap_chunk_text_if_needed(event);
    }
    trim_observer_event_to_budget(
        event,
        TrimOptions {
            allow_cheap_gate: true,
            protect_chunk_text: is_chunk,
        },
    );
}

/// True when the payload is a streaming chunk the [`ObserverChunkCoalescer`] merges.
pub(crate) fn payload_is_coalescable_chunk(payload: &serde_json::Value) -> bool {
    matches!(
        payload
            .pointer("/params/update/sessionUpdate")
            .and_then(|value| value.as_str()),
        Some("agent_message_chunk" | "user_message_chunk" | "agent_thought_chunk")
    )
}

fn chunk_emit_truncation_marker(removed_bytes: usize) -> String {
    format!("…[truncated {removed_bytes} bytes at emit]…")
}

/// Truncate oversized chunk text with a visible gap marker (not schema elision).
fn hard_cap_chunk_text_if_needed(event: &mut ObserverEvent) {
    let Some(text) = event
        .payload
        .pointer("/params/update/content/text")
        .and_then(|value| value.as_str())
    else {
        return;
    };
    if text.len() <= OBSERVER_CHUNK_MAX_TEXT_BYTES {
        if conservative_frame_fits(event) {
            return;
        }
        if serialized_len(event) <= OBSERVER_MAX_PLAINTEXT_LEN {
            return;
        }
    }
    let serialized_budget = chunk_text_only_serialized_budget();
    match cap_chunk_text_visible(text, OBSERVER_CHUNK_MAX_TEXT_BYTES, serialized_budget) {
        Cow::Borrowed(_) => {}
        Cow::Owned(capped) => {
            if let Some(content) = event
                .payload
                .pointer_mut("/params/update/content")
                .and_then(|value| value.as_object_mut())
            {
                content.insert("text".to_string(), serde_json::Value::String(capped));
            }
        }
    }
}

/// Whether merging two chunk text bodies should force a coalescer pre-flush.
pub(crate) fn chunk_text_merge_exceeds_coalesce_budget(existing: &str, incoming: &str) -> bool {
    if existing.len().saturating_add(incoming.len()) >= OBSERVER_CHUNK_MAX_TEXT_BYTES {
        return true;
    }
    let mut merged = String::with_capacity(existing.len() + incoming.len());
    merged.push_str(existing);
    merged.push_str(incoming);
    json_quoted_string_len(&merged) >= chunk_text_only_serialized_budget()
}

/// Trim a coalesced chunk at publish enqueue (protect text from schema elision).
pub(crate) fn fit_observer_chunk_for_publish(event: &mut ObserverEvent) {
    hard_cap_chunk_text_if_needed(event);
    trim_observer_event_to_budget(
        event,
        TrimOptions {
            allow_cheap_gate: false,
            protect_chunk_text: true,
        },
    );
}

/// Trim an oversized observer telemetry frame so its serialized form fits under
/// [`OBSERVER_MAX_PLAINTEXT_LEN`], preserving schema for Desktop consumers.
pub(crate) fn fit_observer_event_to_budget(event: &mut ObserverEvent) {
    trim_observer_event_to_budget(
        event,
        TrimOptions {
            allow_cheap_gate: false,
            protect_chunk_text: false,
        },
    );
}

fn trim_observer_event_to_budget(event: &mut ObserverEvent, opts: TrimOptions) {
    if opts.allow_cheap_gate && conservative_frame_fits(event) {
        return;
    }
    if serialized_len(event) <= OBSERVER_MAX_PLAINTEXT_LEN {
        return;
    }

    cap_observer_metadata(event);
    let original_payload_bytes = value_serialized_len(&event.payload);

    let preserved_chunk_text = if opts.protect_chunk_text {
        chunk_text_from_payload(&event.payload)
    } else {
        None
    };

    if try_trim_leaves(event, &opts) {
        return;
    }

    apply_fallback_stub(
        event,
        original_payload_bytes,
        &opts,
        preserved_chunk_text.as_deref(),
    );
}

fn try_trim_leaves(event: &mut ObserverEvent, opts: &TrimOptions) -> bool {
    for _ in 0..MAX_TRIM_PASSES {
        if serialized_len(event) <= OBSERVER_MAX_PLAINTEXT_LEN {
            return true;
        }
        let overshoot = serialized_len(event).saturating_sub(OBSERVER_MAX_PLAINTEXT_LEN);
        let leaves_this_pass = if overshoot > OBSERVER_MAX_PLAINTEXT_LEN {
            LEAVES_PER_TRIM_PASS
        } else {
            1
        };
        let mut elided = 0usize;
        for _ in 0..leaves_this_pass {
            match largest_shrinkable_leaf(&mut event.payload, &[], opts) {
                Some(leaf) => {
                    elide_leaf(leaf);
                    elided += 1;
                }
                None => break,
            }
        }
        if elided == 0 {
            break;
        }
    }
    serialized_len(event) <= OBSERVER_MAX_PLAINTEXT_LEN
}

fn apply_fallback_stub(
    event: &mut ObserverEvent,
    original_payload_bytes: usize,
    opts: &TrimOptions,
    preserved_chunk_text: Option<&str>,
) {
    let is_chunk = opts.protect_chunk_text || payload_is_coalescable_chunk(&event.payload);
    if is_chunk {
        let mut text = preserved_chunk_text
            .map(|value| value.to_string())
            .or_else(|| {
                event
                    .payload
                    .pointer("/params/update/content/text")
                    .and_then(|value| value.as_str())
                    .map(|value| value.to_string())
            })
            .unwrap_or_default();
        if fit_chunk_preserving_stub(event, original_payload_bytes, &mut text) {
            return;
        }
        event.payload = generic_stub_payload(event, original_payload_bytes);
    } else {
        event.payload = generic_stub_payload(event, original_payload_bytes);
        cap_observer_metadata(event);
    }
    if serialized_len(event) > OBSERVER_MAX_PLAINTEXT_LEN {
        event.kind = elide_middle_for_metadata(&event.kind);
        cap_observer_metadata(event);
    }
}

fn chunk_text_from_payload(payload: &serde_json::Value) -> Option<String> {
    payload
        .pointer("/params/update/content/text")
        .and_then(|value| value.as_str())
        .map(|text| text.to_string())
}

fn generic_stub_payload(event: &ObserverEvent, original_payload_bytes: usize) -> serde_json::Value {
    serde_json::json!({
        "elided": format!("{} payload too large", stub_kind_label(&event.kind)),
        "originalBytes": original_payload_bytes,
    })
}

fn chunk_preserving_stub_payload(
    event: &ObserverEvent,
    original_payload_bytes: usize,
    text: &str,
) -> serde_json::Value {
    let update = event.payload.pointer("/params/update");
    let session_update = update
        .and_then(|value| value.get("sessionUpdate"))
        .cloned()
        .unwrap_or(serde_json::Value::String("agent_message_chunk".into()));
    let message_id = stub_message_id(update.and_then(|value| value.get("messageId")));
    serde_json::json!({
        "method": "session/update",
        "params": {
            "update": {
                "sessionUpdate": session_update,
                "messageId": message_id,
                "content": { "text": text },
                "elidedNonText": format!("{} payload too large", stub_kind_label(&event.kind)),
                "originalBytes": original_payload_bytes,
            }
        }
    })
}

fn stub_message_id(value: Option<&serde_json::Value>) -> serde_json::Value {
    match value {
        Some(serde_json::Value::String(id)) if id.len() <= MAX_STUB_MESSAGE_ID_BYTES => {
            serde_json::Value::String(id.clone())
        }
        Some(serde_json::Value::String(id)) => {
            serde_json::Value::String(truncate_on_char_boundary(id, MAX_STUB_MESSAGE_ID_BYTES))
        }
        _ => serde_json::Value::Null,
    }
}

/// Head/tail retain sizes for chunk emit truncation.
fn chunk_truncation_boundaries(
    s: &str,
    half_budget: usize,
    marker_reserve: usize,
    raw_max: usize,
) -> (usize, usize) {
    let half = half_budget
        .min(raw_max.saturating_sub(marker_reserve) / 2)
        .min(s.len());
    let head_end = floor_char_boundary(s, half);
    let tail_start = ceil_char_boundary(s, s.len().saturating_sub(half));
    (head_end, tail_start.max(head_end))
}

/// Serialized byte budget for `content.text` in a minimal chunk frame (emit hard-cap only).
///
/// Uses a text-only chunk template so non-text overflow on the same payload does not
/// shrink protected chunk text before leaf trim / stub fallback run.
fn chunk_text_only_serialized_budget() -> usize {
    static BUDGET: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BUDGET.get_or_init(|| {
        let minimal = serde_json::json!({
            "method": "session/update",
            "params": {
                "update": {
                    "sessionUpdate": "agent_message_chunk",
                    "messageId": "msg-budget",
                    "content": { "text": "" }
                }
            }
        });
        OBSERVER_MAX_PLAINTEXT_LEN
            .saturating_sub(value_serialized_len(&minimal) + OBSERVER_EVENT_ENVELOPE_UPPER)
    })
}

fn chunk_stub_text_serialized_budget(
    event: &ObserverEvent,
    original_payload_bytes: usize,
) -> usize {
    let mut scratch = event.clone();
    scratch.payload = chunk_preserving_stub_payload(&scratch, original_payload_bytes, "");
    cap_observer_metadata(&mut scratch);
    OBSERVER_MAX_PLAINTEXT_LEN.saturating_sub(serialized_len(&scratch))
}

fn chunk_text_fits_budgets(text: &str, raw_max: usize, serialized_max: usize) -> bool {
    text.len() <= raw_max && json_quoted_string_len(text) <= serialized_max
}

/// Visible head/tail truncation honoring raw and JSON-escape serialized budgets.
fn cap_chunk_text_visible<'a>(
    text: &'a str,
    raw_max: usize,
    serialized_max: usize,
) -> Cow<'a, str> {
    if chunk_text_fits_budgets(text, raw_max, serialized_max) {
        return Cow::Borrowed(text);
    }
    let marker_reserve = chunk_emit_truncation_marker(usize::MAX).len();
    let initial_half = if text.len() > raw_max {
        (raw_max.saturating_sub(marker_reserve) / 2).max(1)
    } else {
        (text.len() / 2).max(1)
    };
    let mut half = initial_half;
    loop {
        let capped = assemble_visible_truncated_chunk(
            text,
            chunk_truncation_boundaries(text, half, marker_reserve, raw_max),
            raw_max,
            serialized_max,
        );
        if chunk_text_fits_budgets(&capped, raw_max, serialized_max) {
            return Cow::Owned(capped);
        }
        if half <= 1 {
            break;
        }
        half /= 2;
    }
    let last = assemble_visible_truncated_chunk(
        text,
        chunk_truncation_boundaries(text, 1, marker_reserve, raw_max),
        raw_max,
        serialized_max,
    );
    if chunk_text_fits_budgets(&last, raw_max, serialized_max) {
        return Cow::Owned(last);
    }
    Cow::Owned(shrink_chunk_text_visible_last_resort(
        text,
        raw_max,
        serialized_max,
        marker_reserve,
    ))
}

fn shrink_chunk_text_visible_last_resort(
    text: &str,
    raw_max: usize,
    serialized_max: usize,
    marker_reserve: usize,
) -> String {
    let mut lo = 1usize;
    let mut hi = text.len().min(raw_max);
    let mut best = assemble_visible_truncated_chunk(
        text,
        chunk_truncation_boundaries(text, 1, marker_reserve, raw_max),
        raw_max,
        serialized_max,
    );
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let capped = assemble_visible_truncated_chunk(
            text,
            chunk_truncation_boundaries(text, mid, marker_reserve, raw_max),
            raw_max,
            serialized_max,
        );
        if chunk_text_fits_budgets(&capped, raw_max, serialized_max) {
            best = capped;
            lo = mid + 1;
        } else {
            hi = mid.saturating_sub(1);
        }
    }
    best
}

fn assemble_visible_truncated_chunk(
    text: &str,
    (head_end, tail_start): (usize, usize),
    raw_max: usize,
    serialized_max: usize,
) -> String {
    let mut removed = tail_start.saturating_sub(head_end);
    if removed == 0 && text.len() > 1 {
        removed = 1;
    }
    let marker = chunk_emit_truncation_marker(removed);
    let tail_len = text.len().saturating_sub(tail_start);
    let mut capped = String::with_capacity(head_end + marker.len() + tail_len);
    capped.push_str(&text[..head_end]);
    capped.push_str(&marker);
    capped.push_str(&text[tail_start..]);
    if capped.len() > raw_max {
        capped = truncate_on_char_boundary(&capped, raw_max);
        let tail_kept = capped
            .strip_prefix(&text[..head_end.min(capped.len())])
            .and_then(|rest| rest.strip_prefix(&marker))
            .map(|tail| tail.len())
            .unwrap_or(0);
        let actual_removed = text
            .len()
            .saturating_sub(head_end.min(capped.len()) + tail_kept);
        if actual_removed != removed {
            let marker = chunk_emit_truncation_marker(actual_removed);
            capped.clear();
            let head_end =
                floor_char_boundary(text, head_end.min(raw_max.saturating_sub(marker.len())));
            capped.push_str(&text[..head_end]);
            capped.push_str(&marker);
            let tail_budget = raw_max.saturating_sub(capped.len());
            if tail_budget > 0 && tail_start < text.len() {
                let tail = truncate_on_char_boundary(&text[tail_start..], tail_budget);
                capped.push_str(&tail);
            }
        }
    }
    if !chunk_text_fits_budgets(&capped, raw_max, serialized_max) && capped.len() > 1 {
        capped = truncate_on_char_boundary(&capped, capped.len().saturating_sub(1));
    }
    capped
}

/// Exact serde_json quoted-string length (including wrapping `"` characters).
fn json_quoted_string_len(value: &str) -> usize {
    2 + value.bytes().map(json_escaped_byte_len).sum::<usize>()
}

fn json_escaped_byte_len(byte: u8) -> usize {
    match byte {
        b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0C => 2,
        0x00..=0x1F => 6,
        _ => 1,
    }
}

/// Shrink chunk text in place until a chunk-preserving stub fits the wire cap.
fn fit_chunk_preserving_stub(
    event: &mut ObserverEvent,
    original_payload_bytes: usize,
    text: &mut String,
) -> bool {
    loop {
        event.payload = chunk_preserving_stub_payload(event, original_payload_bytes, text);
        cap_observer_metadata(event);
        if serialized_len(event) <= OBSERVER_MAX_PLAINTEXT_LEN {
            return true;
        }
        if text.len() <= MIN_CHUNK_STUB_TEXT_BYTES {
            return false;
        }
        let serialized_budget = chunk_stub_text_serialized_budget(event, original_payload_bytes);
        match cap_chunk_text_visible(text, text.len(), serialized_budget) {
            Cow::Borrowed(_) => return false,
            Cow::Owned(next) => {
                if next == *text {
                    return false;
                }
                *text = next;
            }
        }
    }
}

fn stub_kind_label(kind: &str) -> String {
    if kind.len() <= 64 {
        kind.to_string()
    } else {
        elide_middle_for_metadata(kind)
    }
}

/// Conservative **upper** bound on the serialized frame size (never under-estimates
/// JSON escaping or object keys).
fn conservative_frame_fits(event: &ObserverEvent) -> bool {
    conservative_serialized_estimate(event) < OBSERVER_MAX_PLAINTEXT_LEN
}

fn conservative_serialized_estimate(event: &ObserverEvent) -> usize {
    let mut est = 2; // `{` … `}`
    est += conservative_json_string_field("seq", &event.seq.to_string());
    est += conservative_json_string_field("timestamp", &event.timestamp);
    est += conservative_json_string_field("kind", &event.kind);
    est += conservative_optional_number_field("agentIndex", event.agent_index);
    est += conservative_optional_string_field("channelId", event.channel_id.as_deref());
    est += conservative_optional_string_field("sessionId", event.session_id.as_deref());
    est += conservative_optional_string_field("turnId", event.turn_id.as_deref());
    if let Some(started_at) = &event.started_at {
        est += conservative_json_string_field("startedAt", started_at);
    }
    est += 1 + conservative_quoted_string_len("payload") + 1;
    est += conservative_json_value(&event.payload);
    est
}

fn conservative_json_string_field(name: &str, value: &str) -> usize {
    1 + conservative_quoted_string_len(name) + 1 + conservative_quoted_string_len(value)
}

fn conservative_optional_number_field(name: &str, value: Option<usize>) -> usize {
    1 + conservative_quoted_string_len(name)
        + 1
        + match value {
            Some(number) => number.to_string().len(),
            None => 4,
        }
}

fn conservative_optional_string_field(name: &str, value: Option<&str>) -> usize {
    1 + conservative_quoted_string_len(name)
        + 1
        + match value {
            Some(text) => conservative_quoted_string_len(text),
            None => 4,
        }
}

fn conservative_json_value(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::String(s) => conservative_quoted_string_len(s),
        serde_json::Value::Number(number) => number.to_string().len(),
        serde_json::Value::Bool(true) => 4,
        serde_json::Value::Bool(false) => 5,
        serde_json::Value::Null => 4,
        serde_json::Value::Array(items) => {
            let body: usize = items
                .iter()
                .map(conservative_json_value)
                .sum::<usize>()
                .saturating_add(items.len().saturating_sub(1));
            2 + body
        }
        serde_json::Value::Object(map) => {
            let body: usize = map
                .iter()
                .map(|(key, item)| {
                    conservative_quoted_string_len(key) + 1 + conservative_json_value(item)
                })
                .sum::<usize>()
                .saturating_add(map.len().saturating_sub(1));
            2 + body
        }
    }
}

fn conservative_quoted_string_len(value: &str) -> usize {
    2 + value
        .bytes()
        .map(|byte| match byte {
            b'"' | b'\\' => 2,
            0x00..=0x1F => 6,
            _ => 1,
        })
        .sum::<usize>()
}

fn cap_observer_metadata(event: &mut ObserverEvent) {
    cap_optional_string(&mut event.channel_id);
    cap_optional_string(&mut event.session_id);
    cap_optional_string(&mut event.turn_id);
    cap_optional_string(&mut event.started_at);
    if event.kind.len() > MAX_METADATA_FIELD_BYTES {
        event.kind = elide_middle_for_metadata(&event.kind);
    }
}

fn cap_optional_string(field: &mut Option<String>) {
    if let Some(value) = field {
        if value.len() > MAX_METADATA_FIELD_BYTES {
            *value = elide_middle_for_metadata(value);
        }
    }
}

fn elide_middle_for_metadata(value: &str) -> String {
    if value.len() <= MAX_METADATA_FIELD_BYTES {
        return value.to_string();
    }
    let head_end = floor_char_boundary(value, MAX_METADATA_FIELD_BYTES / 3);
    let tail_start = ceil_char_boundary(
        value,
        value.len().saturating_sub(MAX_METADATA_FIELD_BYTES / 3),
    );
    let removed = tail_start.saturating_sub(head_end);
    let mut out = String::with_capacity(MAX_METADATA_FIELD_BYTES + 32);
    out.push_str(&value[..head_end]);
    out.push_str(&format!("…[{removed} bytes elided]…"));
    out.push_str(&value[tail_start..]);
    out
}

pub(crate) fn serialized_len(event: &ObserverEvent) -> usize {
    count_serialized_bytes(event)
}

struct ByteCount(usize);

impl Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn count_serialized_bytes<T: serde::Serialize>(value: &T) -> usize {
    let mut counter = ByteCount(0);
    match serde_json::to_writer(&mut counter, value) {
        Ok(()) => counter.0,
        Err(_) => OBSERVER_MAX_PLAINTEXT_LEN.saturating_add(1),
    }
}

fn value_serialized_len(value: &serde_json::Value) -> usize {
    count_serialized_bytes(value)
}

fn largest_shrinkable_leaf<'a>(
    value: &'a mut serde_json::Value,
    path: &[&str],
    opts: &TrimOptions,
) -> Option<&'a mut serde_json::Value> {
    let best_len = max_shrinkable_len(value, path, opts)?;
    find_leaf_with_len(value, path, opts, best_len)
}

fn max_shrinkable_len(
    value: &serde_json::Value,
    path: &[&str],
    opts: &TrimOptions,
) -> Option<usize> {
    if leaf_path_protected(path, opts) {
        return None;
    }
    match value {
        serde_json::Value::String(s) if leaf_shrinks(s) => Some(s.len()),
        serde_json::Value::String(_) => None,
        serde_json::Value::Array(items) => items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                max_shrinkable_len(item, &append_path_index(path, index), opts)
            })
            .max(),
        serde_json::Value::Object(map) => map
            .iter()
            .filter_map(|(key, item)| {
                max_shrinkable_len(item, &append_path_segment(path, key.as_str()), opts)
            })
            .max(),
        _ => None,
    }
}

fn find_leaf_with_len<'a>(
    value: &'a mut serde_json::Value,
    path: &[&str],
    opts: &TrimOptions,
    target: usize,
) -> Option<&'a mut serde_json::Value> {
    if leaf_path_protected(path, opts) {
        return None;
    }
    match value {
        serde_json::Value::String(s) if s.len() == target && leaf_shrinks(s) => Some(value),
        serde_json::Value::Array(items) => {
            items.iter_mut().enumerate().find_map(|(index, item)| {
                find_leaf_with_len(item, &append_path_index(path, index), opts, target)
            })
        }
        serde_json::Value::Object(map) => map.iter_mut().find_map(|(key, item)| {
            find_leaf_with_len(item, &append_path_segment(path, key.as_str()), opts, target)
        }),
        _ => None,
    }
}

fn leaf_path_protected(path: &[&str], opts: &TrimOptions) -> bool {
    opts.protect_chunk_text && path == CHUNK_TEXT_JSON_PATH
}

fn append_path_segment<'a>(path: &[&'a str], segment: &'a str) -> Vec<&'a str> {
    let mut next = Vec::with_capacity(path.len() + 1);
    next.extend_from_slice(path);
    next.push(segment);
    next
}

fn append_path_index<'a>(path: &[&'a str], _index: usize) -> Vec<&'a str> {
    append_path_segment(path, "_")
}

pub(crate) fn leaf_shrinks(s: &str) -> bool {
    let (head_end, tail_start) = elision_boundaries(s);
    tail_start > head_end && {
        let removed = tail_start - head_end;
        let marker = elision_marker(removed);
        head_end + marker.len() + (s.len() - tail_start) < s.len()
    }
}

fn elide_leaf(leaf: &mut serde_json::Value) {
    let serde_json::Value::String(s) = leaf else {
        return;
    };
    let (head_end, tail_start) = elision_boundaries(s);
    let removed = tail_start - head_end;
    let mut elided = String::with_capacity(head_end + 32 + (s.len() - tail_start));
    elided.push_str(&s[..head_end]);
    elided.push_str(&elision_marker(removed));
    elided.push_str(&s[tail_start..]);
    *s = elided;
}

fn elision_marker(removed_bytes: usize) -> String {
    format!("…[elided {removed_bytes} bytes]…")
}

fn elision_boundaries(s: &str) -> (usize, usize) {
    let head_end = floor_char_boundary(s, OBSERVER_LEAF_RETAIN_BYTES.min(s.len()));
    let tail_start = ceil_char_boundary(s, s.len().saturating_sub(OBSERVER_LEAF_RETAIN_BYTES));
    (head_end, tail_start.max(head_end))
}

fn truncate_on_char_boundary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let end = floor_char_boundary(s, max_bytes);
    s[..end].to_string()
}

fn floor_char_boundary(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Build observer context values from optional channel/session/turn IDs.
pub fn context_for(
    channel_id: Option<uuid::Uuid>,
    session_id: Option<String>,
    turn_id: Option<String>,
) -> ObserverContext {
    ObserverContext {
        channel_id: channel_id.map(|id| id.to_string()),
        session_id,
        turn_id,
        started_at: None,
    }
}

/// Attach the authoritative start timestamp to every observer frame for a turn.
pub fn context_for_turn(
    channel_id: Option<uuid::Uuid>,
    session_id: Option<String>,
    turn_id: String,
    started_at: String,
) -> ObserverContext {
    ObserverContext {
        channel_id: channel_id.map(|id| id.to_string()),
        session_id,
        turn_id: Some(turn_id),
        started_at: Some(started_at),
    }
}

#[cfg(test)]
mod emit_payload_cap_tests {
    use super::*;

    fn sample_event(kind: &str, payload: serde_json::Value) -> ObserverEvent {
        ObserverEvent {
            seq: 1,
            timestamp: "2026-06-16T00:00:00Z".to_string(),
            kind: kind.to_string(),
            agent_index: Some(0),
            channel_id: None,
            session_id: None,
            turn_id: None,
            started_at: None,
            payload,
        }
    }

    fn tool_call_update_payload(raw_output_len: usize) -> serde_json::Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": "sess-1",
                "update": {
                    "sessionUpdate": "tool_call_update",
                    "toolCallId": "tool-bash-1",
                    "status": "in_progress",
                    "rawOutput": "x".repeat(raw_output_len),
                }
            }
        })
    }

    fn assert_frame_within_cap(event: &ObserverEvent) {
        assert!(
            serialized_len(event) <= OBSERVER_MAX_PLAINTEXT_LEN,
            "frame must fit cap (len={})",
            serialized_len(event)
        );
    }

    #[test]
    fn conservative_estimate_is_upper_bound_on_sample_frames() {
        let frames = [
            sample_event("acp_read", serde_json::json!({ "body": "ok" })),
            sample_event(
                "acp_read",
                serde_json::json!({ "body": "\u{1b}".repeat(20_000) }),
            ),
            sample_event("acp_read", tool_call_update_payload(2_000)),
        ];
        for event in frames {
            assert!(
                conservative_serialized_estimate(&event) >= serialized_len(&event),
                "conservative estimate must not under-count serialized size"
            );
        }
    }

    #[test]
    fn small_payload_passes_through_unchanged() {
        let payload = tool_call_update_payload(32);
        let mut event = sample_event("acp_read", payload.clone());
        fit_observer_event_to_budget(&mut event);
        assert_eq!(event.payload, payload);
    }

    #[test]
    fn oversized_payload_preserves_params_update_schema() {
        let payload = tool_call_update_payload(100_000);
        let mut event = sample_event("acp_read", payload);
        fit_observer_event_to_budget(&mut event);

        assert_frame_within_cap(&event);
        let update = &event.payload["params"]["update"];
        assert_eq!(update["sessionUpdate"], "tool_call_update");
        assert_eq!(update["toolCallId"], "tool-bash-1");
        assert_eq!(update["status"], "in_progress");
        assert!(
            update["rawOutput"].as_str().unwrap().contains("…[elided"),
            "oversized leaf must be elided in place, not dropped"
        );
    }

    #[test]
    fn emit_stores_trimmed_payload_in_buffer_and_broadcast() {
        let observer = ObserverHandle::in_process();
        let mut rx = observer.subscribe();
        let payload = tool_call_update_payload(100_000);
        observer.emit("acp_read", Some(0), &ObserverContext::default(), payload);

        let snapshot = observer.snapshot();
        assert_eq!(snapshot.len(), 1);
        assert_frame_within_cap(&snapshot[0]);
        assert_eq!(
            snapshot[0].payload["params"]["update"]["toolCallId"],
            "tool-bash-1"
        );

        let live = rx.try_recv().expect("broadcast must deliver trimmed frame");
        assert_frame_within_cap(&live);
        assert_eq!(
            live.payload["params"]["update"]["toolCallId"],
            "tool-bash-1"
        );
    }

    #[test]
    fn oversized_message_chunk_shows_visible_truncation_at_emit() {
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-1",
                        "content": { "text": "y".repeat(100_000) }
                    }
                }
            }),
        );
        fit_observer_event_at_emit(&mut event);
        let text = event.payload["params"]["update"]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(
            !text.contains("…[elided"),
            "chunks must not inject schema elision markers before coalescing"
        );
        assert!(text.contains("…[truncated"));
        assert!(text.starts_with("y"));
        assert!(text.ends_with("y"));
        assert!(
            text.len() >= 50_000,
            "chunk truncation should retain ~60KB body, got {}",
            text.len()
        );
        assert_frame_within_cap(&event);
    }

    #[test]
    fn conservative_gate_does_not_skip_trim_for_control_char_payload() {
        let esc = "\u{1b}".repeat(20_000);
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({ "method": "session/update", "params": { "update": { "rawOutput": esc } } }),
        );
        assert!(
            !conservative_frame_fits(&event),
            "ESC bytes must not look under-budget via raw-length estimate"
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
    }

    #[test]
    fn conservative_gate_does_not_skip_trim_for_many_small_blocks() {
        let blocks: Vec<serde_json::Value> = (0..2_500)
            .map(|index| serde_json::json!({ "type": "text", "text": format!("block-{index}") }))
            .collect();
        let mut event = sample_event(
            "acp_write",
            serde_json::json!({
                "method": "session/prompt",
                "params": { "prompt": blocks },
            }),
        );
        assert!(
            serialized_len(&event) > OBSERVER_MAX_PLAINTEXT_LEN,
            "precondition: many keyed blocks exceed the cap"
        );
        assert!(
            !conservative_frame_fits(&event),
            "object keys must keep conservative estimate over the cap"
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
    }

    #[test]
    fn chunk_with_large_non_text_field_is_trimmed_at_emit() {
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-img",
                        "content": {
                            "text": "hello",
                            "image": "Z".repeat(120_000),
                        }
                    }
                }
            }),
        );
        assert!(
            serialized_len(&event) > OBSERVER_MAX_PLAINTEXT_LEN,
            "precondition: non-text chunk field blows the cap"
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
        assert_eq!(
            event.payload["params"]["update"]["content"]["text"],
            "hello"
        );
    }

    #[test]
    fn chunk_stub_fallback_preserves_text_when_non_text_overflow() {
        let text = "A".repeat(55_000);
        let floor_leaf = "m".repeat(OBSERVER_LEAF_RETAIN_BYTES);
        let blobs: Vec<serde_json::Value> = (0..45)
            .map(|_| serde_json::Value::String(floor_leaf.clone()))
            .collect();
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-heavy",
                        "content": {
                            "text": text,
                            "blobs": blobs,
                        }
                    }
                }
            }),
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
        let preserved = event.payload["params"]["update"]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(
            preserved.starts_with("AAAA"),
            "chunk stub must preserve hard-capped text, got len={}",
            preserved.len()
        );
        assert!(
            !preserved.contains("…[elided"),
            "chunk text must never receive schema elision markers"
        );
        assert!(
            event.payload["params"]["update"]
                .get("elidedNonText")
                .is_some(),
            "non-shrinkable overflow must fall back to chunk-preserving stub"
        );
    }

    #[test]
    fn chunk_stub_caps_non_string_message_id() {
        let text = "t".repeat(55_000);
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": ["x".repeat(40_000)],
                        "content": {
                            "text": text,
                            "blobs": (0..45).map(|_| serde_json::Value::String("m".repeat(OBSERVER_LEAF_RETAIN_BYTES))).collect::<Vec<_>>(),
                        }
                    }
                }
            }),
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
        assert!(
            event.payload["params"]["update"]["messageId"].is_null()
                || event.payload["params"]["update"]["messageId"]
                    .as_str()
                    .is_some(),
            "stub must not clone arbitrary messageId JSON verbatim"
        );
    }

    #[test]
    fn conservative_frame_fits_for_tiny_payload() {
        let event = sample_event("acp_read", serde_json::json!({ "body": "ok" }));
        assert!(conservative_frame_fits(&event));
    }

    #[test]
    fn metadata_fields_elide_middle_after_stub_fallback() {
        let long = format!(
            "{}{}{}",
            "a".repeat(150),
            "uuid-middle".repeat(20),
            "z".repeat(150)
        );
        let mut event = ObserverEvent {
            seq: 1,
            timestamp: "2026-06-16T00:00:00Z".to_string(),
            kind: "acp_read".to_string(),
            agent_index: None,
            channel_id: Some(long.clone()),
            session_id: Some(long.clone()),
            turn_id: Some(long),
            started_at: None,
            payload: serde_json::json!({ "elided": "stub", "originalBytes": 1 }),
        };
        cap_observer_metadata(&mut event);
        for field in [
            event.channel_id.as_ref().unwrap(),
            event.session_id.as_ref().unwrap(),
            event.turn_id.as_ref().unwrap(),
        ] {
            assert!(field.len() <= MAX_METADATA_FIELD_BYTES);
            assert!(field.starts_with('a'));
            assert!(field.ends_with('z'));
        }
    }

    #[test]
    fn publish_path_always_verifies_exact_size() {
        let esc = "\u{1b}".repeat(20_000);
        let mut event = sample_event("acp_read", serde_json::json!({ "body": esc }));
        fit_observer_event_to_budget(&mut event);
        assert_frame_within_cap(&event);
    }

    #[test]
    fn escape_dense_chunk_text_stays_chunk_preserving_at_emit() {
        let text = "\n".repeat(55_000);
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-dense",
                        "content": { "text": text }
                    }
                }
            }),
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
        assert_eq!(
            event.payload["params"]["update"]["sessionUpdate"],
            "agent_message_chunk"
        );
        let preserved = event.payload["params"]["update"]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(
            preserved.len() >= 5_000,
            "escape-dense chunk must retain substantial text, got len={}",
            preserved.len()
        );
        assert!(
            preserved.contains("…[truncated"),
            "serialized overflow must use visible truncation marker, not silent prefix cut"
        );
        assert!(preserved.starts_with('\n'));
        assert!(preserved.ends_with('\n'));
        assert!(
            !event.payload.get("elided").is_some(),
            "must not fall back to generic elided stub"
        );
    }

    #[test]
    fn json_quoted_string_len_matches_serde() {
        let esc = "\u{1b}".repeat(64);
        let newlines = "\n".repeat(128);
        for sample in ["", "plain", "a\nb\tc\r", esc.as_str(), newlines.as_str()] {
            assert_eq!(
                json_quoted_string_len(sample),
                serde_json::to_string(sample).unwrap().len(),
                "sample={sample:?}"
            );
            assert!(
                conservative_quoted_string_len(sample) >= json_quoted_string_len(sample),
                "cheap gate must not under-estimate serde size"
            );
        }
    }

    #[test]
    fn multiline_chunk_within_wire_cap_is_not_trimmed() {
        let mut text = String::new();
        loop {
            let candidate = format!("{text}line-{}\n", text.matches('\n').count());
            let event = sample_event(
                "acp_read",
                serde_json::json!({
                    "method": "session/update",
                    "params": {
                        "update": {
                            "sessionUpdate": "agent_message_chunk",
                            "messageId": "msg-lines",
                            "content": { "text": candidate }
                        }
                    }
                }),
            );
            if serialized_len(&event) > OBSERVER_MAX_PLAINTEXT_LEN {
                break;
            }
            text = candidate;
        }
        assert!(text.contains('\n'));
        let original = text.clone();
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-lines",
                        "content": { "text": text }
                    }
                }
            }),
        );
        assert!(serialized_len(&event) <= OBSERVER_MAX_PLAINTEXT_LEN);
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
        assert_eq!(
            event.payload["params"]["update"]["content"]["text"],
            original
        );
    }

    #[test]
    fn escape_dense_chunk_stub_fallback_preserves_chunk_schema() {
        let text = "\n".repeat(55_000);
        let floor_leaf = "m".repeat(OBSERVER_LEAF_RETAIN_BYTES);
        let blobs: Vec<serde_json::Value> = (0..45)
            .map(|_| serde_json::Value::String(floor_leaf.clone()))
            .collect();
        let mut event = sample_event(
            "acp_read",
            serde_json::json!({
                "method": "session/update",
                "params": {
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "msg-dense-heavy",
                        "content": {
                            "text": text,
                            "blobs": blobs,
                        }
                    }
                }
            }),
        );
        fit_observer_event_at_emit(&mut event);
        assert_frame_within_cap(&event);
        assert_eq!(
            event.payload["params"]["update"]["sessionUpdate"],
            "agent_message_chunk"
        );
        let preserved = event.payload["params"]["update"]["content"]["text"]
            .as_str()
            .unwrap();
        assert!(
            preserved.len() >= 1_000,
            "stub path must shrink text, not drop chunk"
        );
        assert!(
            preserved.contains("…[truncated"),
            "stub-path serialized overflow must keep visible truncation marker"
        );
        assert!(
            event.payload["params"]["update"]
                .get("elidedNonText")
                .is_some(),
            "must use chunk-preserving stub, not generic elided payload"
        );
    }
}
