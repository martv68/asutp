/* Copyright (C) 2026 БДЗ «ИБ АСУ ТП», команда 8 (НИЯУ МИФИ).
 * Основано на шаблоне app-layer парсера Suricata (OISF), лицензия та же.
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

//! Модуль прикладного уровня OPC UA: определение протокола, состояние
//! потока, транзакции «запрос — ответ» и регистрация парсера в Suricata.

use super::parser::{
    self, Anomaly, Message, MessageType, ParseError, HEADER_LEN, MAX_MESSAGE_SIZE, MIN_BUFFER_SIZE,
};
use crate::applayer::*;
use crate::conf::conf_get;
use crate::core::{ALPROTO_UNKNOWN, IPPROTO_TCP};
use crate::direction::Direction;
use crate::flow::Flow;
use std::collections::VecDeque;
use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerProtoDetectConfProtoDetectionEnabled,
};

/// Предел числа транзакций в одном потоке (настраивается
/// `app-layer.protocols.opcua.max-tx`). При превышении старые незавершённые
/// транзакции принудительно закрываются, ставится событие.
static mut OPCUA_MAX_TX: usize = 256;

pub(super) static mut ALPROTO_OPCUA: AppProto = ALPROTO_UNKNOWN;

/// События для правил: `app-layer-event:opcua.<имя_в_snake_case>`
/// (`InvalidHeader` → `opcua.invalid_header`).
#[derive(AppLayerEvent)]
pub enum OpcUaEvent {
    /// Неизвестный тип сообщения или фрагмента в заголовке UA TCP.
    InvalidHeader,
    /// MessageSize меньше минимального для данного типа сообщения.
    InvalidMessageSize,
    /// MessageSize больше согласованного буфера или общего предела.
    MessageTooLarge,
    /// Размер буфера в Hello меньше 8192 байт.
    BufferTooSmall,
    /// Длина строки или массива выходит за пределы сообщения.
    StringTooLong,
    /// Тело сообщения не разбирается по правилам кодирования UA Binary.
    MalformedBody,
    /// Идентификатор сервиса не из стандартного набора (или не из ns=0).
    UnknownService,
    /// Ответ, для которого не найден запрос.
    UnexpectedResponse,
    /// Лимит `max-tx` исчерпан, старые транзакции закрыты принудительно.
    TooManyTransactions,
    /// После пропуска данных (gap) не удалось найти начало сообщения,
    /// часть потока не разобрана.
    DataAfterGapDropped,
}

fn event_for(anomaly: Anomaly) -> OpcUaEvent {
    match anomaly {
        Anomaly::InvalidHeader => OpcUaEvent::InvalidHeader,
        Anomaly::InvalidMessageSize => OpcUaEvent::InvalidMessageSize,
        Anomaly::MessageTooLarge => OpcUaEvent::MessageTooLarge,
        Anomaly::BufferTooSmall => OpcUaEvent::BufferTooSmall,
        Anomaly::StringTooLong => OpcUaEvent::StringTooLong,
        Anomaly::MalformedBody => OpcUaEvent::MalformedBody,
        Anomaly::UnknownService => OpcUaEvent::UnknownService,
    }
}

/// Транзакция: запрос и ответ на него. HEL — ACK/ERR, OPN — OPN, MSG — MSG с тем
/// же RequestId. CLO и RHE ответа не имеют и завершаются сразу.
#[derive(Default)]
pub struct OpcUaTransaction {
    /// Номер транзакции в потоке, с 1. Suricata нумерует с 0, поэтому
    /// `get_tx`/`free_tx` ищут `tx_id == id + 1` — так же устроен шаблон.
    tx_id: u64,
    pub request: Option<Message>,
    pub response: Option<Message>,
    /// Обе стороны получены (или ответа не ожидается): Suricata может
    /// залогировать и освободить транзакцию.
    complete: bool,
    tx_data: AppLayerTxData,
}

impl OpcUaTransaction {
    /// Сообщение транзакции в заданном направлении.
    pub fn message(&self, direction: Direction) -> Option<&Message> {
        match direction {
            Direction::ToServer => self.request.as_ref(),
            Direction::ToClient => self.response.as_ref(),
        }
    }

    fn message_mut(&mut self, direction: Direction) -> Option<&mut Message> {
        match direction {
            Direction::ToServer => self.request.as_mut(),
            Direction::ToClient => self.response.as_mut(),
        }
    }

    /// Сервис транзакции: из запроса, а если запроса нет — из ответа.
    pub fn service(&self) -> Option<u16> {
        self.request
            .as_ref()
            .and_then(|m| m.service)
            .or_else(|| self.response.as_ref().and_then(|m| m.service))
    }

    fn add_anomalies(&mut self, msg: &Message) {
        for a in &msg.anomalies {
            self.tx_data.set_event(event_for(*a) as u8);
        }
    }

    /// Отметить, что сторона обновилась: детектор и логгер смотрят только
    /// на обновлённые транзакции.
    fn touch(&mut self, direction: Direction) {
        match direction {
            Direction::ToServer => self.tx_data.updated_ts = true,
            Direction::ToClient => self.tx_data.updated_tc = true,
        }
    }

    /// Завершить без ожидания второй стороны (ответ без запроса, лимит
    /// транзакций, событие формата).
    fn force_complete(&mut self) {
        self.complete = true;
        self.touch(Direction::ToServer);
        self.touch(Direction::ToClient);
    }
}

impl Transaction for OpcUaTransaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

pub struct OpcUaState {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<OpcUaTransaction>,
    /// В этом направлении были потеряны данные TCP: следующий блок начинается
    /// с поиска заголовка.
    gap_ts: bool,
    gap_tc: bool,
    /// Сервер подтвердил канал с политикой, отличной от None: тела MSG/CLO
    /// зашифрованы или подписаны и не разбираются. Ставится только по ответу
    /// сервера, чтобы клиент не мог «выключить» разбор фиктивным запросом.
    secured: bool,
    /// Предел размера сообщения в каждом направлении из ACK сервера:
    /// ReceiveBufferSize — для клиента, SendBufferSize — для сервера.
    max_size_ts: u32,
    max_size_tc: u32,
}

impl Default for OpcUaState {
    fn default() -> Self {
        Self {
            state_data: AppLayerStateData::new(),
            tx_id: 0,
            transactions: VecDeque::new(),
            gap_ts: false,
            gap_tc: false,
            secured: false,
            max_size_ts: MAX_MESSAGE_SIZE,
            max_size_tc: MAX_MESSAGE_SIZE,
        }
    }
}

impl State<OpcUaTransaction> for OpcUaState {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&OpcUaTransaction> {
        self.transactions.get(index)
    }
}

impl OpcUaState {
    /// Освобождение транзакции по номеру Suricata (с 0).
    fn free_tx(&mut self, tx_id: u64) {
        if let Some(index) = self.transactions.iter().position(|tx| tx.tx_id == tx_id + 1) {
            self.transactions.remove(index);
        }
    }

    fn get_tx(&self, tx_id: u64) -> Option<&OpcUaTransaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    fn gap_mut(&mut self, direction: Direction) -> &mut bool {
        match direction {
            Direction::ToServer => &mut self.gap_ts,
            Direction::ToClient => &mut self.gap_tc,
        }
    }

    /// Новая транзакция. При исчерпании лимита все незавершённые
    /// транзакции закрываются (Suricata их освободит), а на новой ставится
    /// событие — разбор потока продолжается, как в парсерах ENIP и MQTT.
    fn new_tx(&mut self) -> OpcUaTransaction {
        self.tx_id += 1;
        let mut tx = OpcUaTransaction { tx_id: self.tx_id, ..Default::default() };
        if self.transactions.len() >= unsafe { OPCUA_MAX_TX } {
            for old in self.transactions.iter_mut().filter(|t| !t.complete) {
                old.force_complete();
            }
            tx.tx_data.set_event(OpcUaEvent::TooManyTransactions as u8);
        }
        tx
    }

    /// Завершённая транзакция без сообщений — только с событием.
    fn push_event(&mut self, event: OpcUaEvent) {
        let mut tx = self.new_tx();
        tx.tx_data.set_event(event as u8);
        tx.force_complete();
        self.transactions.push_back(tx);
    }

    /// Индекс транзакции, у которой в этом направлении начато фрагментами `C`,
    /// но не завершено сообщение с таким RequestId.
    fn open_chunk(&self, direction: Direction, request_id: u32) -> Option<usize> {
        self.transactions.iter().position(|tx| {
            matches!(tx.message(direction), Some(m)
                if m.msg_type == MessageType::MSG && !m.is_final() && m.request_id == Some(request_id))
                && (direction == Direction::ToClient || tx.response.is_none())
        })
    }

    fn parse(&mut self, input: &[u8], direction: Direction) -> AppLayerResult {
        let mut start = input;

        // После пропуска данных ищем начало следующего сообщения; что перед
        // ним — потеряно. Если заголовка нет во всём блоке, блок отброшен.
        if *self.gap_mut(direction) {
            let header = (0..input.len().saturating_sub(HEADER_LEN - 1))
                .find(|&k| parser::probe_header(&input[k..]).is_some());
            match header {
                Some(offset) => {
                    *self.gap_mut(direction) = false;
                    start = &input[offset..];
                }
                None => {
                    self.push_event(OpcUaEvent::DataAfterGapDropped);
                    return AppLayerResult::ok();
                }
            }
        }

        while !start.is_empty() {
            let max_size = match direction {
                Direction::ToServer => self.max_size_ts,
                Direction::ToClient => self.max_size_tc,
            };
            let result = parser::parse_message(start, max_size, self.secured, |rid| {
                self.open_chunk(direction, rid).is_some()
            });
            match result {
                Ok((rem, msg)) => {
                    start = rem;
                    self.handle(msg, direction);
                }
                Err(ParseError::Incomplete(total)) => {
                    // total — длина сообщения от начала `start`; этого хватит,
                    // чтобы при следующем вызове разобрать его целиком.
                    let consumed = input.len() - start.len();
                    return AppLayerResult::incomplete(consumed as u32, total as u32);
                }
                Err(ParseError::Invalid(anomaly)) => {
                    // Заголовок не OPC UA: поток рассинхронизирован или это
                    // другой протокол. Фиксируем событие и прекращаем разбор
                    // потока — Suricata больше не вызовет парсер для него
                    // (так же ведёт себя шаблон).
                    self.push_event(event_for(anomaly));
                    return AppLayerResult::err();
                }
            }
        }
        AppLayerResult::ok()
    }

    fn handle(&mut self, msg: Message, direction: Direction) {
        if direction == Direction::ToClient {
            match msg.msg_type {
                // Политику канала подтверждает только сервер.
                MessageType::OPN => self.secured = msg.is_secured(),
                // Согласованные размеры буферов ограничивают MessageSize в обе стороны.
                MessageType::ACK => {
                    if let Some(h) = msg.hello {
                        if h.receive_buffer_size >= MIN_BUFFER_SIZE {
                            self.max_size_ts = h.receive_buffer_size;
                        }
                        if h.send_buffer_size >= MIN_BUFFER_SIZE {
                            self.max_size_tc = h.send_buffer_size;
                        }
                    }
                }
                _ => {}
            }
        }
        if msg.continuation && self.append_chunk(&msg, direction) {
            return;
        }
        match direction {
            Direction::ToServer => self.add_request(msg),
            Direction::ToClient => self.add_response(msg),
        }
    }

    /// Очередной фрагмент уже начатого сообщения: прибавить к первому.
    fn append_chunk(&mut self, msg: &Message, direction: Direction) -> bool {
        let Some(index) = msg.request_id.and_then(|rid| self.open_chunk(direction, rid)) else {
            return false;
        };
        let tx = &mut self.transactions[index];
        tx.add_anomalies(msg);
        if let Some(first) = tx.message_mut(direction) {
            first.chunk_type = msg.chunk_type;
            first.size = first.size.saturating_add(msg.size);
            if msg.error_code.is_some() {
                first.error_code = msg.error_code;
                first.error_reason = msg.error_reason.clone();
            }
        }
        // Запрос завершает только прерывание: на целый запрос ещё ждём ответ.
        if msg.chunk_type == b'A' || (direction == Direction::ToClient && msg.is_final()) {
            tx.complete = true;
        }
        tx.touch(direction);
        true
    }

    fn add_request(&mut self, msg: Message) {
        let mut tx = self.new_tx();
        tx.add_anomalies(&msg);
        // CLO и RHE ответа не имеют; прерванное сообщение (`A`) тоже закрыто.
        tx.complete = matches!(msg.msg_type, MessageType::CLO | MessageType::RHE)
            || msg.chunk_type == b'A';
        tx.request = Some(msg);
        tx.touch(Direction::ToServer);
        self.transactions.push_back(tx);
    }

    fn add_response(&mut self, msg: Message) {
        match self.find_pending(&msg) {
            Some(index) => {
                let tx = &mut self.transactions[index];
                tx.add_anomalies(&msg);
                tx.complete = msg.is_final();
                tx.response = Some(msg);
                tx.touch(Direction::ToClient);
            }
            None => {
                // RHE — первое сообщение обратного подключения, запроса у него
                // нет по протоколу; прочие ответы без запроса — аномалия.
                let mut tx = self.new_tx();
                tx.add_anomalies(&msg);
                if msg.msg_type != MessageType::RHE {
                    tx.tx_data.set_event(OpcUaEvent::UnexpectedResponse as u8);
                }
                tx.response = Some(msg);
                tx.force_complete();
                self.transactions.push_back(tx);
            }
        }
    }

    /// Индекс транзакции, ответом на запрос которой является `msg`.
    fn find_pending(&self, msg: &Message) -> Option<usize> {
        let position = |want: &dyn Fn(&Message) -> bool| {
            self.transactions.iter().position(|tx| {
                !tx.complete
                    && tx.response.is_none()
                    && matches!(tx.request, Some(ref r) if want(r))
            })
        };
        match msg.msg_type {
            MessageType::ACK => position(&|r| r.msg_type == MessageType::HEL),
            // ERR отвечает на HEL, а внутри канала — на любой запрос.
            MessageType::ERR => {
                position(&|r| r.msg_type == MessageType::HEL).or_else(|| position(&|_| true))
            }
            // В защищённом канале RequestId не виден — берём самый старый
            // ожидающий запрос того же типа.
            MessageType::OPN | MessageType::MSG => position(&|r| {
                r.msg_type == msg.msg_type
                    && (msg.request_id.is_none() || r.request_id == msg.request_id)
            }),
            _ => None,
        }
    }
}

/// Определение протокола по заголовку первого сообщения. Возвращает
/// направление, в котором такое сообщение идёт по протоколу: HEL — от
/// клиента, ACK/ERR/RHE — от сервера, прочие — как пришло. Если оно не
/// совпадает с направлением TCP (обратное подключение, Part 6, 7.1.3),
/// Suricata по `rdir` переворачивает поток.
fn probe(input: &[u8], direction: Direction) -> Option<Direction> {
    Some(match parser::probe_header(input)? {
        MessageType::HEL => Direction::ToServer,
        MessageType::ACK | MessageType::ERR | MessageType::RHE => Direction::ToClient,
        _ => direction,
    })
}

// C exports.

/// Probing-парсер: вызывается Suricata для первых байтов нового потока в
/// каждом направлении (не меньше `min_depth`, не больше `max_depth` байт).
unsafe extern "C" fn opcua_probing_parser(
    _flow: *const Flow, direction: u8, input: *const u8, input_len: u32, rdir: *mut u8,
) -> AppProto {
    if input_len >= HEADER_LEN as u32 && !input.is_null() {
        let slice = build_slice!(input, input_len as usize);
        let given = Direction::from(direction);
        if let Some(actual) = probe(slice, given) {
            if actual != given && !rdir.is_null() {
                *rdir = actual as u8;
            }
            SCLogNotice!(
                "protocol detected by {}{} header",
                std::str::from_utf8(&slice[0..3]).unwrap_or("?"),
                slice[3] as char
            );
            return ALPROTO_OPCUA;
        }
    }
    ALPROTO_UNKNOWN
}

extern "C" fn opcua_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    Box::into_raw(Box::<OpcUaState>::default()) as *mut c_void
}

unsafe extern "C" fn opcua_state_free(state: *mut c_void) {
    drop(Box::from_raw(state as *mut OpcUaState));
}

unsafe extern "C" fn opcua_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, OpcUaState);
    state.free_tx(tx_id);
}

/// Общая часть `parse_ts`/`parse_tc`. Флаг EOF не проверяется: последний
/// сегмент (обычно CLO) разбирается как обычный.
unsafe fn parse_slice(
    state: *mut c_void, stream_slice: StreamSlice, direction: Direction,
) -> AppLayerResult {
    let state = cast_pointer!(state, OpcUaState);
    if stream_slice.is_gap() {
        *state.gap_mut(direction) = true;
        return AppLayerResult::ok();
    }
    state.parse(stream_slice.as_slice(), direction)
}

unsafe extern "C" fn opcua_parse_request(
    _flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *const c_void,
) -> AppLayerResult {
    parse_slice(state, stream_slice, Direction::ToServer)
}

unsafe extern "C" fn opcua_parse_response(
    _flow: *mut Flow, state: *mut c_void, _pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *const c_void,
) -> AppLayerResult {
    parse_slice(state, stream_slice, Direction::ToClient)
}

unsafe extern "C" fn opcua_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, OpcUaState);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn opcua_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, OpcUaState);
    state.tx_id
}

/// Прогресс транзакции по направлениям (0 — идёт, 1 — завершено; порог
/// завершения `tx_comp_st_*` = 1). Сторона завершена, когда её сообщение
/// получено целиком (последний фрагмент); транзакция без ожидаемого ответа
/// завершена сразу в обе стороны.
unsafe extern "C" fn opcua_tx_get_alstate_progress(tx: *mut c_void, direction: u8) -> c_int {
    let tx = cast_pointer!(tx, OpcUaTransaction);
    if tx.complete {
        return 1;
    }
    match tx.message(Direction::from(direction)) {
        Some(m) if m.is_final() => 1,
        _ => 0,
    }
}

export_tx_data_get!(opcua_get_tx_data, OpcUaTransaction);
export_state_data_get!(opcua_get_state_data, OpcUaState);

/// Имя протокола для конфигурации и правил (`alert opcua ...`).
const PARSER_NAME: &[u8] = b"opcua\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterOpcUaParser() {
    // Порт по умолчанию (IANA 4840); фактический список портов для
    // определения протокола берётся из `detection-ports` в suricata.yaml.
    let default_port = CString::new("[4840]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(opcua_probing_parser),
        probe_tc: Some(opcua_probing_parser),
        // Probing-парсеру нужен заголовок (8 байт); больше 16 байт для
        // решения не требуется.
        min_depth: HEADER_LEN as u16,
        max_depth: 16,
        state_new: opcua_state_new,
        state_free: opcua_state_free,
        tx_free: opcua_state_tx_free,
        parse_ts: opcua_parse_request,
        parse_tc: opcua_parse_response,
        get_tx_count: opcua_state_get_tx_count,
        get_tx: opcua_state_get_tx,
        // Значение прогресса, при котором сторона транзакции считается
        // завершённой (см. opcua_tx_get_alstate_progress).
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: opcua_tx_get_alstate_progress,
        get_eventinfo: Some(OpcUaEvent::get_event_info),
        get_eventinfo_byid: Some(OpcUaEvent::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(state_get_tx_iterator::<OpcUaState, OpcUaTransaction>),
        get_tx_data: opcua_get_tx_data,
        get_state_data: opcua_get_state_data,
        apply_tx_config: None,
        // Парсер переживает пропуски в TCP-потоке (ресинхронизация по заголовку).
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: None,
        get_frame_name_by_id: None,
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        // Второй аргумент — включить probing-парсер в дополнение к портам.
        let alproto = AppLayerRegisterProtocolDetection(&parser, 1);
        ALPROTO_OPCUA = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.opcua.max-tx") {
            match val.parse::<usize>() {
                Ok(v) if v > 0 => OPCUA_MAX_TX = v,
                _ => {
                    SCLogError!("Invalid value for opcua.max-tx");
                }
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_OPCUA);
        SCLogNotice!("Rust opcua parser registered.");
    } else {
        SCLogNotice!("Protocol detector and parser disabled for OPCUA.");
    }
}

#[cfg(test)]
mod test {
    use super::super::parser::testutil::*;
    use super::*;

    const READ: u16 = 631;
    const WRITE: u16 = 673;

    #[test]
    fn test_probe() {
        let hel = frame(b"HEL", b'F', &hello_body(65536, 65536));
        assert_eq!(probe(&hel, Direction::ToServer), Some(Direction::ToServer));
        // HEL в направлении к клиенту — обратное подключение, поток надо перевернуть.
        assert_eq!(probe(&hel, Direction::ToClient), Some(Direction::ToServer));
        let ack = frame(b"ACK", b'F', &hello_body(65536, 65536)[..20]);
        assert_eq!(probe(&ack, Direction::ToClient), Some(Direction::ToClient));
        assert_eq!(probe(&ack, Direction::ToServer), Some(Direction::ToClient));
        let msg = frame(b"MSG", b'F', &msg_body(1, &[0; 8]));
        assert_eq!(probe(&msg, Direction::ToServer), Some(Direction::ToServer));
        assert_eq!(probe(b"GET / HTTP/1.1\r\n", Direction::ToServer), None);
        assert_eq!(probe(&hel[..7], Direction::ToServer), None);
    }

    #[test]
    fn hello_ack_transaction() {
        let mut state = OpcUaState::default();
        let hel = frame(b"HEL", b'F', &hello_body(65536, 65536));
        assert_eq!(state.parse(&hel, Direction::ToServer), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 1);
        assert!(!state.transactions[0].complete);

        let ack = frame(b"ACK", b'F', &hello_body(65535, 32768)[..20]);
        assert_eq!(state.parse(&ack, Direction::ToClient), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 1);
        let tx = &state.transactions[0];
        assert!(tx.complete);
        assert_eq!(tx.request.as_ref().unwrap().msg_type, MessageType::HEL);
        assert_eq!(tx.response.as_ref().unwrap().msg_type, MessageType::ACK);
        // Пределы размера взяты из ACK.
        assert_eq!((state.max_size_ts, state.max_size_tc), (65535, 32768));
    }

    #[test]
    fn requests_matched_by_request_id() {
        let mut state = OpcUaState::default();
        let mut input = request(1, READ, 1, &[]);
        input.extend(request(2, WRITE, 2, &[]));
        assert_eq!(state.parse(&input, Direction::ToServer), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 2);

        // Ответ на второй запрос приходит первым.
        let resp = response(2, WRITE + 3, 2, 0);
        assert_eq!(state.parse(&resp, Direction::ToClient), AppLayerResult::ok());
        assert!(!state.transactions[0].complete);
        assert!(state.transactions[1].complete);
        assert_eq!(state.transactions[1].service(), Some(WRITE));
        assert_eq!(state.transactions[1].response.as_ref().unwrap().service_result, Some(0));

        let resp = response(1, READ + 3, 1, 0x801f_0000);
        assert_eq!(state.parse(&resp, Direction::ToClient), AppLayerResult::ok());
        assert!(state.transactions[0].complete);
        assert_eq!(state.transactions[0].service(), Some(READ));

        // Ответ без запроса — отдельная транзакция с событием.
        let resp = response(99, READ + 3, 9, 0);
        assert_eq!(state.parse(&resp, Direction::ToClient), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 3);
        assert!(state.transactions[2].request.is_none());
        assert!(state.transactions[2].complete);
    }

    #[test]
    fn incomplete_and_invalid_input() {
        let mut state = OpcUaState::default();
        let hel = frame(b"HEL", b'F', &hello_body(65536, 65536));
        let mut two = hel.clone();
        two.extend_from_slice(&hel);
        assert_eq!(state.parse(&two[..5], Direction::ToServer), AppLayerResult::incomplete(0, 8));
        assert_eq!(
            state.parse(&two[..70], Direction::ToServer),
            AppLayerResult::incomplete(60, 60)
        );
        assert_eq!(state.transactions.len(), 1);

        // Не OPC UA: событие и остановка разбора потока.
        let r = state.parse(b"XXXF\x20\x00\x00\x00", Direction::ToServer);
        assert_eq!(r, AppLayerResult::err());
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions[1].complete);
        assert!(state.transactions[1].request.is_none());
    }

    #[test]
    fn chunked_request() {
        let mut state = OpcUaState::default();
        let mut part = four_byte_nodeid(WRITE);
        part.extend(request_header(11));
        let first = frame(b"MSG", b'C', &msg_body(8, &part));
        let last = frame(b"MSG", b'F', &msg_body(8, &[0xaa; 16]));
        assert_eq!(state.parse(&first, Direction::ToServer), AppLayerResult::ok());
        assert_eq!(state.parse(&last, Direction::ToServer), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 1);
        let req = state.transactions[0].request.as_ref().unwrap();
        assert_eq!(req.service, Some(WRITE));
        assert!(req.is_final());
        assert_eq!(req.size, first.len() as u32 + last.len() as u32);
        assert!(!state.transactions[0].complete);
    }

    #[test]
    fn secured_channel_confirmed_by_server_only() {
        let mut state = OpcUaState::default();
        let mut body = u32le(0);
        body.extend(ua_str("http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"));
        body.extend(ua_str("CERT"));
        body.extend(ua_str("THUMB"));
        body.extend([0xde, 0xad, 0xbe, 0xef]); // зашифрованное тело
        let opn = frame(b"OPN", b'F', &body);
        // Запрос клиента сам по себе режим не меняет.
        assert_eq!(state.parse(&opn, Direction::ToServer), AppLayerResult::ok());
        assert!(!state.secured);
        assert_eq!(state.parse(&opn, Direction::ToClient), AppLayerResult::ok());
        assert!(state.secured);
        assert_eq!(state.transactions.len(), 1);
        assert!(state.transactions[0].complete);

        let msg = frame(b"MSG", b'F', &msg_body(3, &[0x11; 32]));
        assert_eq!(state.parse(&msg, Direction::ToServer), AppLayerResult::ok());
        assert_eq!(state.parse(&msg, Direction::ToClient), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions[1].complete);
        assert_eq!(state.transactions[1].service(), None);
        assert_eq!(state.transactions[1].request.as_ref().unwrap().channel_id, Some(5));
    }

    #[test]
    fn too_many_transactions_keeps_parsing() {
        let mut state = OpcUaState::default();
        let limit = unsafe { OPCUA_MAX_TX };
        let mut input = Vec::new();
        for rid in 0..=(limit as u32) {
            input.extend(request(rid, READ, rid, &[]));
        }
        assert_eq!(state.parse(&input, Direction::ToServer), AppLayerResult::ok());
        assert_eq!(state.transactions.len(), limit + 1);
        // Старые закрыты принудительно, последняя открыта и несёт событие.
        assert!(state.transactions.iter().take(limit).all(|tx| tx.complete));
        assert!(!state.transactions[limit].complete);
        // Разбор продолжается.
        let resp = response(limit as u32, READ + 3, limit as u32, 0);
        assert_eq!(state.parse(&resp, Direction::ToClient), AppLayerResult::ok());
        assert!(state.transactions[limit].complete);
    }

    #[test]
    fn resync_after_gap() {
        let mut state = OpcUaState::default();
        state.gap_ts = true;
        let mut input = vec![0x55u8; 13]; // хвост потерянного сообщения
        input.extend(request(7, READ, 7, &[]));
        assert_eq!(state.parse(&input, Direction::ToServer), AppLayerResult::ok());
        assert!(!state.gap_ts);
        assert_eq!(state.transactions.len(), 1);
        assert_eq!(state.transactions[0].service(), Some(READ));

        state.gap_ts = true;
        assert_eq!(state.parse(&[0x55u8; 40], Direction::ToServer), AppLayerResult::ok());
        assert!(state.gap_ts);
        assert_eq!(state.transactions.len(), 2);
        assert!(state.transactions[1].complete);
    }

    #[test]
    fn reverse_hello_and_clo_complete_immediately() {
        let mut state = OpcUaState::default();
        let mut body = ua_str("urn:server");
        body.extend(ua_str("opc.tcp://client:4840/"));
        let rhe = frame(b"RHE", b'F', &body);
        assert_eq!(state.parse(&rhe, Direction::ToClient), AppLayerResult::ok());
        assert!(state.transactions[0].complete);
        assert!(state.transactions[0].request.is_none());

        let clo = frame(b"CLO", b'F', &msg_body(5, &four_byte_nodeid(452)));
        assert_eq!(state.parse(&clo, Direction::ToServer), AppLayerResult::ok());
        assert!(state.transactions[1].complete);
    }
}
