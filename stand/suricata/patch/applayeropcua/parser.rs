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

//! Разбор сообщений OPC UA (транспорт UA TCP, двоичное кодирование).
//!
//! Разбирается заголовок UA TCP, сообщения HEL, ACK, ERR, RHE целиком и
//! сообщения OPN, MSG, CLO до идентификатора сервиса, заголовка
//! запроса/ответа и нескольких полей, важных для правил: политика и режим
//! безопасности, тип маркера пользователя, код результата.

use nom7::bytes::complete::take;
use nom7::error::{make_error, ErrorKind};
use nom7::number::complete::{le_i32, le_u16, le_u32, le_u8};
use nom7::{Err, IResult};

pub const HEADER_LEN: usize = 8;
/// Верхняя граница MessageSize. Реальные фрагменты не превышают согласованный
/// в HEL/ACK буфер (обычно 64 КиБ), большее значение — мусор или атака.
pub const MAX_MESSAGE_SIZE: u32 = 16 * 1024 * 1024;
/// Минимальный размер буферов в HEL по спецификации (часть 6, 7.1.2.3).
pub const MIN_BUFFER_SIZE: u32 = 8192;
pub const SECURITY_POLICY_NONE: &str = "http://opcfoundation.org/UA/SecurityPolicy#None";

/// Тип сообщения UA TCP — первые три байта заголовка. Номера нужны
/// ключевому слову `opcua.msg_type`.
#[allow(non_camel_case_types)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    #[default]
    HEL = 1,
    ACK = 2,
    ERR = 3,
    RHE = 4,
    OPN = 5,
    MSG = 6,
    CLO = 7,
}

impl MessageType {
    pub const ALL: [MessageType; 7] = [
        MessageType::HEL,
        MessageType::ACK,
        MessageType::ERR,
        MessageType::RHE,
        MessageType::OPN,
        MessageType::MSG,
        MessageType::CLO,
    ];

    pub fn tag(self) -> &'static str {
        match self {
            MessageType::HEL => "HEL",
            MessageType::ACK => "ACK",
            MessageType::ERR => "ERR",
            MessageType::RHE => "RHE",
            MessageType::OPN => "OPN",
            MessageType::MSG => "MSG",
            MessageType::CLO => "CLO",
        }
    }

    fn from_tag(b: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.tag().as_bytes() == b)
    }

    /// Минимальная длина сообщения вместе с заголовком.
    fn min_size(self) -> u32 {
        match self {
            MessageType::HEL => 32,
            MessageType::ACK => 28,
            MessageType::ERR | MessageType::RHE => 16,
            MessageType::OPN | MessageType::MSG | MessageType::CLO => 24,
        }
    }
}

/// Сервисы OPC UA: идентификатор двоичного кодирования запроса
/// (`<Имя>Request_Encoding_DefaultBinary`) и имя. У ответа идентификатор
/// на 3 больше. ServiceFault — только ответ.
pub const SERVICES: [(u16, &str); 38] = [
    (397, "ServiceFault"),
    (422, "FindServers"),
    (428, "GetEndpoints"),
    (437, "RegisterServer"),
    (446, "OpenSecureChannel"),
    (452, "CloseSecureChannel"),
    (461, "CreateSession"),
    (467, "ActivateSession"),
    (473, "CloseSession"),
    (479, "Cancel"),
    (488, "AddNodes"),
    (494, "AddReferences"),
    (500, "DeleteNodes"),
    (506, "DeleteReferences"),
    (527, "Browse"),
    (533, "BrowseNext"),
    (554, "TranslateBrowsePathsToNodeIds"),
    (560, "RegisterNodes"),
    (566, "UnregisterNodes"),
    (615, "QueryFirst"),
    (621, "QueryNext"),
    (631, "Read"),
    (664, "HistoryRead"),
    (673, "Write"),
    (700, "HistoryUpdate"),
    (712, "Call"),
    (751, "CreateMonitoredItems"),
    (763, "ModifyMonitoredItems"),
    (769, "SetMonitoringMode"),
    (775, "SetTriggering"),
    (781, "DeleteMonitoredItems"),
    (787, "CreateSubscription"),
    (793, "ModifySubscription"),
    (799, "SetPublishingMode"),
    (826, "Publish"),
    (832, "Republish"),
    (841, "TransferSubscriptions"),
    (847, "DeleteSubscriptions"),
];
pub const SERVICE_FAULT: u16 = 397;
pub const ACTIVATE_SESSION: u16 = 467;

/// MessageSecurityMode из запроса OpenSecureChannel.
pub const SECURITY_MODES: [(u32, &str); 4] =
    [(0, "Invalid"), (1, "None"), (2, "Sign"), (3, "SignAndEncrypt")];

/// Тип маркера пользователя в ActivateSession (идентификатор кодирования).
pub const IDENTITY_TOKENS: [(u16, &str); 4] =
    [(321, "Anonymous"), (324, "UserName"), (327, "X509"), (940, "Issued")];

/// Имя по номеру из таблицы вида `SERVICES`.
pub fn name_of<T: PartialEq + Copy>(table: &[(T, &'static str)], value: T) -> Option<&'static str> {
    table.iter().find(|(v, _)| *v == value).map(|(_, name)| *name)
}

/// Номер по имени из таблицы. Регистр и подчёркивания не важны:
/// `ActivateSession`, `activate_session`, `ACTIVATESESSION` — одно и то же.
pub fn value_of<T: Copy>(table: &[(T, &'static str)], name: &str) -> Option<T> {
    let key = |s: &str| s.replace('_', "").to_ascii_lowercase();
    let wanted = key(name);
    table.iter().find(|(_, n)| key(n) == wanted).map(|(v, _)| *v)
}

/// По идентификатору типа из тела сообщения — (идентификатор запроса,
/// это ответ). `None`, если это не стандартный сервис.
pub fn classify_service(type_id: u32) -> Option<(u16, bool)> {
    let id = u16::try_from(type_id).ok()?;
    let known = |id: u16| SERVICES.iter().any(|(v, _)| *v == id);
    if known(id) {
        return Some((id, id == SERVICE_FAULT));
    }
    if id >= 3 && known(id - 3) && id - 3 != SERVICE_FAULT {
        return Some((id - 3, true));
    }
    None
}

/// Отклонения от формата, замеченные при разборе. Превращаются в события
/// прикладного уровня (`app-layer-event:opcua.*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anomaly {
    InvalidHeader,
    InvalidMessageSize,
    MessageTooLarge,
    BufferTooSmall,
    StringTooLong,
    MalformedBody,
    UnknownService,
}

#[derive(Debug)]
pub enum ParseError {
    /// Нужно столько байт от начала входа, чтобы продолжить.
    Incomplete(usize),
    Invalid(Anomaly),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hello {
    pub protocol_version: u32,
    pub receive_buffer_size: u32,
    pub send_buffer_size: u32,
    pub max_message_size: u32,
    pub max_chunk_count: u32,
}

/// Одно сообщение UA TCP (один фрагмент).
#[derive(Clone, Debug, Default)]
pub struct Message {
    pub msg_type: MessageType,
    /// `F` — последний фрагмент, `C` — промежуточный, `A` — прерывание.
    pub chunk_type: u8,
    pub size: u32,
    /// Фрагмент уже начатого сообщения: тела сервиса в нём нет, поля ниже
    /// (кроме кода ошибки при прерывании) не заполняются.
    pub continuation: bool,

    pub hello: Option<Hello>,
    pub endpoint_url: Option<String>,
    pub server_uri: Option<String>,
    pub error_code: Option<u32>,
    pub error_reason: Option<String>,

    pub channel_id: Option<u32>,
    pub token_id: Option<u32>,
    pub security_policy: Option<String>,
    pub sequence_number: Option<u32>,
    pub request_id: Option<u32>,

    pub type_id: Option<u32>,
    /// Идентификатор запроса сервиса из `SERVICES` (у ответа — его запроса).
    pub service: Option<u16>,
    pub is_response: bool,
    pub request_handle: Option<u32>,
    pub service_result: Option<u32>,
    pub security_mode: Option<u32>,
    pub identity_token: Option<u32>,

    pub anomalies: Vec<Anomaly>,
}

impl Message {
    pub fn is_final(&self) -> bool {
        self.chunk_type != b'C'
    }

    /// Политика безопасности из OPN не None: тела MSG/CLO в этом канале
    /// зашифрованы или подписаны и дальше заголовка безопасности не разбираются.
    pub fn is_secured(&self) -> bool {
        matches!(self.security_policy, Some(ref p) if p != SECURITY_POLICY_NONE)
    }
}

/// Заголовок UA TCP: тип, тип фрагмента, MessageSize.
fn parse_header(input: &[u8]) -> Result<(MessageType, u8, u32), ParseError> {
    if input.len() < HEADER_LEN {
        return Err(ParseError::Incomplete(HEADER_LEN));
    }
    let msg_type =
        MessageType::from_tag(&input[0..3]).ok_or(ParseError::Invalid(Anomaly::InvalidHeader))?;
    let chunk_type = input[3];
    if !matches!(chunk_type, b'F' | b'C' | b'A') {
        return Err(ParseError::Invalid(Anomaly::InvalidHeader));
    }
    let size = u32::from_le_bytes([input[4], input[5], input[6], input[7]]);
    if size > MAX_MESSAGE_SIZE {
        return Err(ParseError::Invalid(Anomaly::MessageTooLarge));
    }
    if size < msg_type.min_size() {
        return Err(ParseError::Invalid(Anomaly::InvalidMessageSize));
    }
    Ok((msg_type, chunk_type, size))
}

/// Правдоподобный заголовок — для определения протокола и ресинхронизации.
pub fn probe_header(input: &[u8]) -> Option<MessageType> {
    parse_header(input).ok().map(|(t, _, _)| t)
}

/// Разбирает одно сообщение с начала `input`.
///
/// `max_size` — предел MessageSize для этого направления (буфер из ACK, пока
/// его нет — `MAX_MESSAGE_SIZE`). `secured` — канал открыт с политикой,
/// отличной от None: тела MSG и CLO не разбираются. `is_continuation(request_id)`
/// — сообщение с таким RequestId в этом направлении уже начато фрагментом `C`.
pub fn parse_message<F>(
    input: &[u8], max_size: u32, secured: bool, is_continuation: F,
) -> Result<(&[u8], Message), ParseError>
where
    F: Fn(u32) -> bool,
{
    let (msg_type, chunk_type, size) = parse_header(input)?;
    if size > max_size {
        return Err(ParseError::Invalid(Anomaly::MessageTooLarge));
    }
    let size = size as usize;
    if input.len() < size {
        return Err(ParseError::Incomplete(size));
    }
    let mut msg = Message { msg_type, chunk_type, size: size as u32, ..Default::default() };
    if let Err(e) = parse_body(&input[HEADER_LEN..size], &mut msg, secured, &is_continuation) {
        msg.anomalies.push(match e {
            Err::Error(ref err) | Err::Failure(ref err) if err.code == ErrorKind::TooLarge => {
                Anomaly::StringTooLong
            }
            _ => Anomaly::MalformedBody,
        });
    }
    Ok((&input[size..], msg))
}

fn parse_body<'a, F>(
    i: &'a [u8], msg: &mut Message, secured: bool, is_continuation: &F,
) -> IResult<&'a [u8], ()>
where
    F: Fn(u32) -> bool,
{
    match msg.msg_type {
        MessageType::HEL => {
            let (i, hello) = parse_hello_fields(i)?;
            if hello.receive_buffer_size < MIN_BUFFER_SIZE
                || hello.send_buffer_size < MIN_BUFFER_SIZE
            {
                msg.anomalies.push(Anomaly::BufferTooSmall);
            }
            msg.hello = Some(hello);
            let (i, url) = ua_string(i)?;
            msg.endpoint_url = url;
            Ok((i, ()))
        }
        MessageType::ACK => {
            let (i, hello) = parse_hello_fields(i)?;
            msg.hello = Some(hello);
            Ok((i, ()))
        }
        MessageType::ERR => parse_error(i, msg),
        MessageType::RHE => {
            let (i, server_uri) = ua_string(i)?;
            let (i, url) = ua_string(i)?;
            msg.server_uri = server_uri;
            msg.endpoint_url = url;
            Ok((i, ()))
        }
        MessageType::OPN => parse_open(i, msg),
        MessageType::MSG | MessageType::CLO => {
            let (i, channel_id) = le_u32(i)?;
            let (i, token_id) = le_u32(i)?;
            msg.channel_id = Some(channel_id);
            msg.token_id = Some(token_id);
            if secured {
                return Ok((i, ()));
            }
            let (i, request_id) = parse_sequence_header(i, msg)?;
            msg.continuation = is_continuation(request_id);
            if msg.chunk_type == b'A' {
                return parse_error(i, msg);
            }
            if msg.continuation {
                return Ok((i, ()));
            }
            parse_service(i, msg)
        }
    }
}

fn parse_hello_fields(i: &[u8]) -> IResult<&[u8], Hello> {
    let (i, protocol_version) = le_u32(i)?;
    let (i, receive_buffer_size) = le_u32(i)?;
    let (i, send_buffer_size) = le_u32(i)?;
    let (i, max_message_size) = le_u32(i)?;
    let (i, max_chunk_count) = le_u32(i)?;
    let hello = Hello {
        protocol_version,
        receive_buffer_size,
        send_buffer_size,
        max_message_size,
        max_chunk_count,
    };
    Ok((i, hello))
}

/// Код ошибки и текст: тело ERR и фрагмента-прерывания `A`. Код
/// записывается до разбора текста, чтобы не потеряться при битой длине строки.
fn parse_error<'a>(i: &'a [u8], msg: &mut Message) -> IResult<&'a [u8], ()> {
    let (i, code) = le_u32(i)?;
    msg.error_code = Some(code);
    let (i, reason) = ua_string(i)?;
    msg.error_reason = reason;
    Ok((i, ()))
}

/// SequenceNumber и RequestId; возвращает RequestId.
fn parse_sequence_header<'a>(i: &'a [u8], msg: &mut Message) -> IResult<&'a [u8], u32> {
    let (i, seq) = le_u32(i)?;
    let (i, request_id) = le_u32(i)?;
    msg.sequence_number = Some(seq);
    msg.request_id = Some(request_id);
    Ok((i, request_id))
}

/// OPN: SecureChannelId, асимметричный заголовок безопасности, затем (только в
/// политике None) заголовок последовательности и тело OpenSecureChannel.
fn parse_open<'a>(i: &'a [u8], msg: &mut Message) -> IResult<&'a [u8], ()> {
    let (i, channel_id) = le_u32(i)?;
    msg.channel_id = Some(channel_id);
    let (i, policy) = ua_string(i)?;
    msg.security_policy = policy;
    let (i, _sender_certificate) = ua_bytestring(i)?;
    let (i, _receiver_thumbprint) = ua_bytestring(i)?;
    if msg.is_secured() {
        return Ok((i, ()));
    }
    let (i, _) = parse_sequence_header(i, msg)?;
    let (i, ()) = parse_service(i, msg)?;
    if msg.is_response {
        // OpenSecureChannelResponse: ServerProtocolVersion, затем SecurityToken
        // (ChannelId, TokenId, ...).
        let (i, _server_protocol_version) = le_u32(i)?;
        let (i, channel_id) = le_u32(i)?;
        let (i, token_id) = le_u32(i)?;
        msg.channel_id = Some(channel_id);
        msg.token_id = Some(token_id);
        return Ok((i, ()));
    }
    // OpenSecureChannelRequest: ClientProtocolVersion, RequestType, SecurityMode.
    let (i, _client_protocol_version) = le_u32(i)?;
    let (i, _request_type) = le_u32(i)?;
    let (i, security_mode) = le_u32(i)?;
    msg.security_mode = Some(security_mode);
    Ok((i, ()))
}

/// Идентификатор сервиса, заголовок запроса/ответа и — для ActivateSession —
/// тип маркера пользователя. Идентификаторы сервисов определены только в
/// пространстве имён 0.
fn parse_service<'a>(i: &'a [u8], msg: &mut Message) -> IResult<&'a [u8], ()> {
    let (i, (ns, type_id)) = ua_nodeid(i)?;
    msg.type_id = type_id;
    match type_id.filter(|_| ns == 0).and_then(classify_service) {
        Some((service, is_response)) => {
            msg.service = Some(service);
            msg.is_response = is_response;
        }
        None => msg.anomalies.push(Anomaly::UnknownService),
    }
    if msg.is_response {
        let (i, (handle, result)) = ua_response_header(i)?;
        msg.request_handle = Some(handle);
        msg.service_result = Some(result);
        return Ok((i, ()));
    }
    let (i, handle) = ua_request_header(i)?;
    msg.request_handle = Some(handle);
    if msg.service == Some(ACTIVATE_SESSION) {
        let (i, token) = parse_activate_session_token(i)?;
        msg.identity_token = token;
        return Ok((i, ()));
    }
    Ok((i, ()))
}

/// ActivateSessionRequest до поля UserIdentityToken: ClientSignature,
/// ClientSoftwareCertificates[], LocaleIds[], затем ExtensionObject маркера.
fn parse_activate_session_token(i: &[u8]) -> IResult<&[u8], Option<u32>> {
    let (i, _algorithm) = ua_string(i)?;
    let (i, _signature) = ua_bytestring(i)?;
    let (mut i, count) = ua_array_len(i)?;
    for _ in 0..count {
        i = ua_bytestring(i)?.0; // CertificateData
        i = ua_bytestring(i)?.0; // Signature
    }
    let (mut i, count) = ua_array_len(i)?;
    for _ in 0..count {
        i = ua_string(i)?.0;
    }
    ua_extension_object_type(i)
}

/// Длина массива: Int32, −1 означает пустой массив.
fn ua_array_len(i: &[u8]) -> IResult<&[u8], usize> {
    let (i, len) = le_i32(i)?;
    if len < 0 {
        return Ok((i, 0));
    }
    // Каждый элемент занимает не меньше байта, иначе длина заведомо ложная.
    if len as usize > i.len() {
        return Err(Err::Error(make_error(i, ErrorKind::TooLarge)));
    }
    Ok((i, len as usize))
}

/// String: длина Int32 и байты UTF-8; −1 — пустое значение.
fn ua_string(i: &[u8]) -> IResult<&[u8], Option<String>> {
    let (i, bytes) = ua_bytestring(i)?;
    Ok((i, bytes.map(|b| String::from_utf8_lossy(b).into_owned())))
}

fn ua_bytestring(i: &[u8]) -> IResult<&[u8], Option<&[u8]>> {
    let (i, len) = le_i32(i)?;
    if len < 0 {
        return Ok((i, None));
    }
    if len as usize > i.len() {
        return Err(Err::Error(make_error(i, ErrorKind::TooLarge)));
    }
    let (i, bytes) = take(len as usize)(i)?;
    Ok((i, Some(bytes)))
}

/// NodeId: (пространство имён, числовой идентификатор); для строкового,
/// GUID и байтового идентификатора — None. Байт кодирования 0–5; биты 0x40 и
/// 0x80 допустимы только в ExpandedNodeId, в NodeId это ошибка формата.
fn ua_nodeid(i: &[u8]) -> IResult<&[u8], (u16, Option<u32>)> {
    let (i, encoding) = le_u8(i)?;
    match encoding {
        0 => {
            let (i, id) = le_u8(i)?;
            Ok((i, (0, Some(id as u32))))
        }
        1 => {
            let (i, ns) = le_u8(i)?;
            let (i, id) = le_u16(i)?;
            Ok((i, (ns as u16, Some(id as u32))))
        }
        2 => {
            let (i, ns) = le_u16(i)?;
            let (i, id) = le_u32(i)?;
            Ok((i, (ns, Some(id))))
        }
        3..=5 => {
            let (i, ns) = le_u16(i)?;
            let i = match encoding {
                3 => ua_string(i)?.0,
                4 => take(16usize)(i)?.0,
                _ => ua_bytestring(i)?.0,
            };
            Ok((i, (ns, None)))
        }
        _ => Err(Err::Error(make_error(i, ErrorKind::Tag))),
    }
}

/// ExtensionObject: NodeId типа, байт кодирования, тело. Возвращает числовой
/// тип из пространства имён 0.
fn ua_extension_object_type(i: &[u8]) -> IResult<&[u8], Option<u32>> {
    let (i, (ns, type_id)) = ua_nodeid(i)?;
    let (i, encoding) = le_u8(i)?;
    let i = match encoding {
        0 => i,
        1 => ua_bytestring(i)?.0,
        2 => ua_string(i)?.0,
        _ => return Err(Err::Error(make_error(i, ErrorKind::Tag))),
    };
    Ok((i, if ns == 0 { type_id } else { None }))
}

/// DiagnosticInfo: байт-маска и присутствующие по ней поля; вложенная
/// диагностика — рекурсивно.
fn ua_diagnostic_info(i: &[u8]) -> IResult<&[u8], ()> {
    let (mut i, mask) = le_u8(i)?;
    for bit in [0x01u8, 0x02, 0x04, 0x08] {
        if mask & bit != 0 {
            i = le_i32(i)?.0; // SymbolicId, NamespaceUri, LocalizedText, Locale
        }
    }
    if mask & 0x10 != 0 {
        i = ua_string(i)?.0; // AdditionalInfo
    }
    if mask & 0x20 != 0 {
        i = le_u32(i)?.0; // InnerStatusCode
    }
    if mask & 0x40 != 0 {
        i = ua_diagnostic_info(i)?.0; // InnerDiagnosticInfo
    }
    Ok((i, ()))
}

/// RequestHeader; возвращает RequestHandle.
fn ua_request_header(i: &[u8]) -> IResult<&[u8], u32> {
    let (i, _authentication_token) = ua_nodeid(i)?;
    let (i, _timestamp) = take(8usize)(i)?;
    let (i, request_handle) = le_u32(i)?;
    let (i, _return_diagnostics) = le_u32(i)?;
    let (i, _audit_entry_id) = ua_string(i)?;
    let (i, _timeout_hint) = le_u32(i)?;
    let (i, _additional_header) = ua_extension_object_type(i)?;
    Ok((i, request_handle))
}

/// ResponseHeader целиком; возвращает (RequestHandle, ServiceResult).
fn ua_response_header(i: &[u8]) -> IResult<&[u8], (u32, u32)> {
    let (i, _timestamp) = take(8usize)(i)?;
    let (i, request_handle) = le_u32(i)?;
    let (i, service_result) = le_u32(i)?;
    let (i, _service_diagnostics) = ua_diagnostic_info(i)?;
    let (mut i, count) = ua_array_len(i)?; // StringTable
    for _ in 0..count {
        i = ua_string(i)?.0;
    }
    let (i, _additional_header) = ua_extension_object_type(i)?;
    Ok((i, (request_handle, service_result)))
}

/// Сборка сообщений для тестов этого и соседних модулей.
#[cfg(test)]
pub(super) mod testutil {
    use super::HEADER_LEN;

    pub const NULL: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

    pub fn u32le(v: u32) -> Vec<u8> {
        v.to_le_bytes().to_vec()
    }

    pub fn ua_str(s: &str) -> Vec<u8> {
        let mut v = (s.len() as i32).to_le_bytes().to_vec();
        v.extend_from_slice(s.as_bytes());
        v
    }

    /// Сообщение с вычисленным MessageSize.
    pub fn frame(tag: &[u8; 3], chunk: u8, body: &[u8]) -> Vec<u8> {
        let mut v = tag.to_vec();
        v.push(chunk);
        v.extend_from_slice(&((body.len() + HEADER_LEN) as u32).to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    pub fn hello_body(recv: u32, send: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(u32le(0));
        b.extend(u32le(recv));
        b.extend(u32le(send));
        b.extend(u32le(0));
        b.extend(u32le(0));
        b.extend(ua_str("opc.tcp://opcua-server:4840/"));
        b
    }

    /// RequestHeader: AuthenticationToken (двухбайтовый NodeId 0), Timestamp,
    /// RequestHandle, ReturnDiagnostics, AuditEntryId (null), TimeoutHint,
    /// AdditionalHeader (пустой ExtensionObject).
    pub fn request_header(handle: u32) -> Vec<u8> {
        let mut b = vec![0x00, 0x00];
        b.extend([0u8; 8]);
        b.extend(u32le(handle));
        b.extend(u32le(0));
        b.extend(NULL);
        b.extend(u32le(10000));
        b.extend([0x00, 0x00, 0x00]);
        b
    }

    pub fn response_header(handle: u32, result: u32) -> Vec<u8> {
        let mut b = vec![0u8; 8];
        b.extend(u32le(handle));
        b.extend(u32le(result));
        b.push(0x00); // ServiceDiagnostics: DiagnosticInfo с пустой маской
        b.extend(NULL); // StringTable (пустой массив)
        b.extend([0x00, 0x00, 0x00]); // AdditionalHeader
        b
    }

    pub fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|k| u8::from_str_radix(&s[k..k + 2], 16).unwrap()).collect()
    }

    pub fn parse(input: &[u8]) -> Result<(&[u8], super::Message), super::ParseError> {
        super::parse_message(input, super::MAX_MESSAGE_SIZE, false, |_| false)
    }

    pub fn four_byte_nodeid(id: u16) -> Vec<u8> {
        let mut b = vec![0x01, 0x00];
        b.extend(id.to_le_bytes());
        b
    }

    /// Тело MSG: SecureChannelId 5, TokenId 1, SequenceNumber 2, RequestId.
    pub fn msg_body(request_id: u32, service_part: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(u32le(5));
        b.extend(u32le(1));
        b.extend(u32le(2));
        b.extend(u32le(request_id));
        b.extend_from_slice(service_part);
        b
    }

    pub fn request(request_id: u32, type_id: u16, handle: u32, tail: &[u8]) -> Vec<u8> {
        let mut part = four_byte_nodeid(type_id);
        part.extend(request_header(handle));
        part.extend_from_slice(tail);
        frame(b"MSG", b'F', &msg_body(request_id, &part))
    }

    pub fn response(request_id: u32, type_id: u16, handle: u32, result: u32) -> Vec<u8> {
        let mut part = four_byte_nodeid(type_id);
        part.extend(response_header(handle, result));
        frame(b"MSG", b'F', &msg_body(request_id, &part))
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    const READ: u16 = 631;
    const WRITE: u16 = 673;

    #[test]
    fn hello_and_size_limits() {
        let buf = frame(b"HEL", b'F', &hello_body(65536, 65536));
        assert_eq!(buf.len(), 60);
        let (rem, msg) = parse(&buf).unwrap();
        assert!(rem.is_empty());
        assert_eq!(msg.msg_type, MessageType::HEL);
        assert_eq!(msg.hello.unwrap().receive_buffer_size, 65536);
        assert_eq!(msg.endpoint_url.as_deref(), Some("opc.tcp://opcua-server:4840/"));
        assert!(msg.anomalies.is_empty());
        assert_eq!(probe_header(&buf), Some(MessageType::HEL));

        let (_, msg) = parse(&frame(b"HEL", b'F', &hello_body(1024, 65536))).unwrap();
        assert_eq!(msg.anomalies, vec![Anomaly::BufferTooSmall]);

        // Предел из ACK: ровно 60 байт проходит, 59 — нет.
        assert!(parse_message(&buf, 60, false, |_| false).is_ok());
        assert!(matches!(
            parse_message(&buf, 59, false, |_| false),
            Err(ParseError::Invalid(Anomaly::MessageTooLarge))
        ));
    }

    #[test]
    fn incomplete_and_invalid() {
        let buf = frame(b"HEL", b'F', &hello_body(65536, 65536));
        assert!(matches!(parse(&buf[..5]), Err(ParseError::Incomplete(8))));
        assert!(matches!(parse(&buf[..30]), Err(ParseError::Incomplete(60))));
        let mut two = buf.clone();
        two.extend_from_slice(&buf);
        let (rem, _) = parse(&two).unwrap();
        assert_eq!(rem.len(), 60);

        let invalid = |input: &[u8], anomaly| {
            assert!(matches!(parse(input), Err(ParseError::Invalid(a)) if a == anomaly));
        };
        invalid(b"XXXF\x20\x00\x00\x00", Anomaly::InvalidHeader);
        invalid(b"HELX\x20\x00\x00\x00", Anomaly::InvalidHeader);
        invalid(b"HELF\x08\x00\x00\x00", Anomaly::InvalidMessageSize);
        invalid(b"MSGF\x00\x00\x00\x7f", Anomaly::MessageTooLarge);
        assert_eq!(probe_header(b"HELF\x08\x00\x00\x00"), None);
        assert_eq!(probe_header(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn error_message_and_string_too_long() {
        let mut body = u32le(0x8019_0000);
        body.extend(ua_str("Bad_SecurityChecksFailed"));
        let (_, msg) = parse(&frame(b"ERR", b'F', &body)).unwrap();
        assert_eq!(msg.error_code, Some(0x8019_0000));
        assert_eq!(msg.error_reason.as_deref(), Some("Bad_SecurityChecksFailed"));

        let mut body = u32le(0x8000_0000);
        body.extend(u32le(1000));
        body.extend(b"short");
        let (_, msg) = parse(&frame(b"ERR", b'F', &body)).unwrap();
        assert_eq!(msg.error_code, Some(0x8000_0000));
        assert_eq!(msg.anomalies, vec![Anomaly::StringTooLong]);
    }

    #[test]
    fn open_secure_channel_none() {
        let mut body = u32le(0);
        body.extend(ua_str(SECURITY_POLICY_NONE));
        body.extend(NULL);
        body.extend(NULL);
        body.extend(u32le(1));
        body.extend(u32le(1));
        body.extend(four_byte_nodeid(446));
        body.extend(request_header(1));
        body.extend(u32le(0)); // ClientProtocolVersion
        body.extend(u32le(0)); // RequestType = Issue
        body.extend(u32le(1)); // SecurityMode = None
        body.extend(NULL); // ClientNonce
        body.extend(u32le(3_600_000));
        let (_, msg) = parse(&frame(b"OPN", b'F', &body)).unwrap();
        assert_eq!(msg.security_policy.as_deref(), Some(SECURITY_POLICY_NONE));
        assert!(!msg.is_secured());
        assert_eq!(msg.service, Some(446));
        assert!(!msg.is_response);
        assert_eq!(msg.request_id, Some(1));
        assert_eq!(msg.security_mode, Some(1));
        assert!(msg.anomalies.is_empty());
    }

    #[test]
    fn read_request_and_response() {
        let mut tail = vec![0u8; 8]; // MaxAge
        tail.extend(u32le(0)); // TimestampsToReturn
        tail.extend(NULL); // NodesToRead (не разбирается)
        let (_, msg) = parse(&request(3, READ, 7, &tail)).unwrap();
        assert_eq!(msg.channel_id, Some(5));
        assert_eq!(msg.token_id, Some(1));
        assert_eq!(msg.request_id, Some(3));
        assert_eq!(msg.type_id, Some(631));
        assert_eq!(msg.service, Some(READ));
        assert!(!msg.is_response);
        assert_eq!(msg.request_handle, Some(7));
        assert_eq!(msg.service_result, None);
        assert!(msg.anomalies.is_empty());

        let (_, msg) = parse(&response(3, READ + 3, 7, 0x801f_0000)).unwrap();
        assert_eq!(msg.service, Some(READ));
        assert!(msg.is_response);
        assert_eq!(msg.request_handle, Some(7));
        assert_eq!(msg.service_result, Some(0x801f_0000));
    }

    #[test]
    fn service_fault_and_unknown() {
        let (_, msg) = parse(&response(9, SERVICE_FAULT, 9, 0x8020_0000)).unwrap();
        assert_eq!(msg.service, Some(SERVICE_FAULT));
        assert!(msg.is_response);
        assert_eq!(msg.service_result, Some(0x8020_0000));

        let (_, msg) = parse(&request(4, 60000, 1, &[])).unwrap();
        assert_eq!(msg.service, None);
        assert_eq!(msg.anomalies, vec![Anomaly::UnknownService]);

        // Тот же номер из чужого пространства имён — не сервис.
        let mut part = vec![0x01, 0x02]; // четырёхбайтовый NodeId, ns=2
        part.extend(WRITE.to_le_bytes());
        part.extend(request_header(1));
        let (_, msg) = parse(&frame(b"MSG", b'F', &msg_body(1, &part))).unwrap();
        assert_eq!(msg.type_id, Some(673));
        assert_eq!(msg.service, None);
        assert_eq!(msg.anomalies, vec![Anomaly::UnknownService]);

        let mut part = vec![0x41, 0x00]; // бит 0x40 в NodeId недопустим
        part.extend(WRITE.to_le_bytes());
        let (_, msg) = parse(&frame(b"MSG", b'F', &msg_body(1, &part))).unwrap();
        assert_eq!(msg.anomalies, vec![Anomaly::MalformedBody]);
    }

    #[test]
    fn activate_session_anonymous() {
        let mut tail = Vec::new();
        tail.extend(NULL); // ClientSignature.Algorithm
        tail.extend(NULL); // ClientSignature.Signature
        tail.extend(u32le(0)); // ClientSoftwareCertificates: 0
        tail.extend(u32le(1)); // LocaleIds: 1
        tail.extend(ua_str("en"));
        tail.extend(four_byte_nodeid(321)); // AnonymousIdentityToken
        tail.push(0x01);
        tail.extend(ua_str("anonymous")); // тело: String PolicyId
        tail.extend(NULL); // UserTokenSignature.Algorithm
        tail.extend(NULL);
        let (_, msg) = parse(&request(6, ACTIVATE_SESSION, 2, &tail)).unwrap();
        assert_eq!(msg.service, Some(ACTIVATE_SESSION));
        assert_eq!(msg.identity_token, Some(321));
        assert!(msg.anomalies.is_empty());
    }

    #[test]
    fn chunks_and_abort() {
        let mut part = four_byte_nodeid(WRITE);
        part.extend(request_header(11));
        let (_, msg) = parse(&frame(b"MSG", b'C', &msg_body(8, &part))).unwrap();
        assert_eq!(msg.service, Some(WRITE));
        assert!(!msg.is_final());
        assert!(!msg.continuation);

        let next = frame(b"MSG", b'F', &msg_body(8, &[0xaa; 16]));
        let (_, msg) = parse_message(&next, MAX_MESSAGE_SIZE, false, |rid| rid == 8).unwrap();
        assert!(msg.continuation);
        assert!(msg.is_final());
        assert_eq!(msg.service, None);
        assert!(msg.anomalies.is_empty());

        let mut abort = msg_body(8, &[]);
        abort.extend(u32le(0x8007_0000));
        abort.extend(ua_str("Bad_RequestTooLarge"));
        let buf = frame(b"MSG", b'A', &abort);
        let (_, msg) = parse_message(&buf, MAX_MESSAGE_SIZE, false, |rid| rid == 8).unwrap();
        assert_eq!(msg.error_code, Some(0x8007_0000));
        assert!(msg.continuation);
    }

    /// Реальные байты со стенда (asyncua): ACK, OPN-запрос и OPN-ответ.
    #[test]
    fn real_ack_and_open_secure_channel() {
        let ack = hex("41434b461c00000000000000ffff0000ffff00000000400641060000");
        let (_, msg) = parse(&ack).unwrap();
        assert_eq!(msg.msg_type, MessageType::ACK);
        let h = msg.hello.unwrap();
        assert_eq!((h.receive_buffer_size, h.send_buffer_size), (65535, 65535));
        assert_eq!((h.max_message_size, h.max_chunk_count), (104_857_600, 1601));

        let req = hex("4f504e4684000000000000002f000000687474703a2f2f6f7063666f756e646174696f6e2e6f72672f55412f5365637572697479506f6c696379234e6f6e65ffffffffffffffff01000000010000000100be0100005432433b7a6fdd010100000000000000ffffffffe80300000000000000000000000000010000000000000080ee3600");
        let (_, msg) = parse(&req).unwrap();
        assert_eq!(msg.service, Some(446));
        assert!(!msg.is_response);
        assert_eq!(msg.security_mode, Some(1));
        assert_eq!(msg.request_handle, Some(1));
        assert!(msg.anomalies.is_empty());

        let resp = hex("4f504e4687000000060000002f000000687474703a2f2f6f7063666f756e646174696f6e2e6f72672f55412f5365637572697479506f6c696379234e6f6e65ffffffffffffffff01000000010000000100c101ee51433b7a6fdd010100000000000000000000000000000000000000060000000d000000c651433b7a6fdd0180ee360000000000");
        let (_, msg) = parse(&resp).unwrap();
        assert_eq!(msg.service, Some(446));
        assert!(msg.is_response);
        assert_eq!(msg.service_result, Some(0));
        assert_eq!(msg.channel_id, Some(6));
        assert_eq!(msg.token_id, Some(13));
        assert!(msg.anomalies.is_empty());
    }

    #[test]
    fn names_and_ids() {
        assert_eq!(classify_service(673), Some((WRITE, false)));
        assert_eq!(classify_service(676), Some((WRITE, true)));
        assert_eq!(classify_service(397), Some((SERVICE_FAULT, true)));
        assert_eq!(classify_service(400), None);
        assert_eq!(classify_service(70000), None);

        assert_eq!(name_of(&SERVICES, WRITE), Some("Write"));
        assert_eq!(name_of(&SERVICES, 1), None);
        for s in ["ActivateSession", "activate_session", "ACTIVATE_SESSION", "activateSession"] {
            assert_eq!(value_of(&SERVICES, s), Some(ACTIVATE_SESSION), "{}", s);
        }
        assert_eq!(value_of(&SERVICES, "673"), None);
        assert_eq!(value_of(&IDENTITY_TOKENS, "x509"), Some(327));
        assert_eq!(value_of(&SECURITY_MODES, "sign_and_encrypt"), Some(3));
        assert_eq!(MessageType::from_tag(b"OPN"), Some(MessageType::OPN));
        assert_eq!(MessageType::HEL.tag(), "HEL");
    }
}
