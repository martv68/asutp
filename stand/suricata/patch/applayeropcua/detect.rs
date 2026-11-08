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

//! Ключевые слова правил для OPC UA.
//!
//! Числовые (`opcua.service:673`, `opcua.status:>=0x80000000`, имя
//! `opcua.service:Write`, отрицание `opcua.msg_type:!HEL`): `opcua.msg_type`,
//! `opcua.service`, `opcua.status`, `opcua.security_mode`, `opcua.identity_token`.
//! Буферы для `content`/`pcre`: `opcua.security_policy`, `opcua.endpoint_url`.
//!
//! Все ключевые слова смотрят на сообщение в проверяемом направлении:
//! в запросе — на запрос, в ответе — на ответ. Исключение — `opcua.service`
//! для ответа ServiceFault: он относится к сервису запроса, чтобы правило
//! «отказ ActivateSession» записывалось как
//! `flow:to_client; opcua.service:ActivateSession; opcua.status:>=0x80000000`.

use super::opcua::{OpcUaTransaction, ALPROTO_OPCUA};
use super::parser::{
    value_of, MessageType, IDENTITY_TOKENS, SECURITY_MODES, SERVICES, SERVICE_FAULT,
};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_uint, DetectIntType, DetectUintData, DetectUintMode, SCDetectU16Free,
    SCDetectU16Match, SCDetectU32Free, SCDetectU32Match, SCDetectU8Free, SCDetectU8Match,
};
use crate::detect::{helper_keyword_register_sticky_buffer, SigTableElmtStickyBuffer};
use crate::direction::Direction;
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectBufferSetActiveList,
    SCDetectHelperBufferMpmRegister, SCDetectHelperBufferRegister, SCDetectHelperKeywordRegister,
    SCDetectSignatureSetAppProto, SCSigMatchAppendSMToList, SCSigTableAppLiteElmt, SigMatchCtx,
    Signature,
};

/// Значение числового ключевого слова из правила: число с операцией
/// сравнения (`673`, `>=0x80000000`, `!5`) или имя из таблицы `names`
/// (`Write`, `!publish`).
fn parse_value<T: DetectIntType>(
    raw: *const c_char, names: &[(T, &'static str)],
) -> Option<DetectUintData<T>> {
    let s = unsafe { CStr::from_ptr(raw) }.to_str().ok()?.trim();
    if let Ok((_, ctx)) = detect_parse_uint::<T>(s) {
        return Some(ctx);
    }
    let (name, mode) = match s.strip_prefix('!') {
        Some(rest) => (rest.trim(), DetectUintMode::DetectUintModeNe),
        None => (s, DetectUintMode::DetectUintModeEqual),
    };
    Some(DetectUintData { arg1: value_of(names, name)?, arg2: T::min_value(), mode })
}

/// Сервис для `opcua.service`: в ответе ServiceFault — сервис запроса.
fn service_of(tx: &OpcUaTransaction, direction: Direction) -> Option<u16> {
    match tx.message(direction)?.service {
        Some(SERVICE_FAULT) => tx.service(),
        other => other,
    }
}

/// Числовое ключевое слово над полем транзакции: функция `$register`
/// регистрирует в Suricata имя, разбор значения из правила (`$parse`),
/// сравнение (`$match`, `$free` из `detect::uint`) и получение значения из
/// транзакции в проверяемом направлении (`$get`).
macro_rules! uint_keyword {
    ($register:ident, $name:literal, $desc:literal, $ty:ty,
     $match:path, $free:path, $parse:expr, $get:expr) => {
        unsafe fn $register() {
            static mut KW_ID: u16 = 0;
            static mut BUF_ID: c_int = 0;

            unsafe extern "C" fn setup(
                de: *mut DetectEngineCtx, s: *mut Signature, raw: *const c_char,
            ) -> c_int {
                if SCDetectSignatureSetAppProto(s, ALPROTO_OPCUA) != 0 {
                    return -1;
                }
                let parse: fn(*const c_char) -> Option<DetectUintData<$ty>> = $parse;
                let Some(ctx) = parse(raw) else {
                    return -1;
                };
                let ctx = Box::into_raw(Box::new(ctx)) as *mut c_void;
                if SCSigMatchAppendSMToList(de, s, KW_ID, ctx as *mut SigMatchCtx, BUF_ID)
                    .is_null()
                {
                    free(std::ptr::null_mut(), ctx);
                    return -1;
                }
                0
            }

            unsafe extern "C" fn matcher(
                _de: *mut DetectEngineThreadCtx, _f: *mut Flow, flags: u8, _state: *mut c_void,
                tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
            ) -> c_int {
                let tx = cast_pointer!(tx, OpcUaTransaction);
                let ctx = cast_pointer!(ctx, DetectUintData<$ty>);
                let get: fn(&OpcUaTransaction, Direction) -> Option<$ty> = $get;
                match get(tx, Direction::from(flags)) {
                    Some(v) => $match(v, ctx),
                    None => 0,
                }
            }

            unsafe extern "C" fn free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
                $free(cast_pointer!(ctx, DetectUintData<$ty>));
            }

            let name = concat!($name, "\0").as_ptr() as *const c_char;
            let kw = SCSigTableAppLiteElmt {
                name,
                desc: concat!($desc, "\0").as_ptr() as *const c_char,
                url: concat!("/rules/opcua-keywords.html", "\0").as_ptr() as *const c_char,
                AppLayerTxMatch: Some(matcher),
                Setup: Some(setup),
                Free: Some(free),
                flags: 0,
            };
            KW_ID = SCDetectHelperKeywordRegister(&kw);
            BUF_ID = SCDetectHelperBufferRegister(
                name,
                ALPROTO_OPCUA,
                STREAM_TOSERVER | STREAM_TOCLIENT,
            );
        }
    };
}

/// Буфер для `content`/`pcre` над строковым полем `$field` сообщения.
macro_rules! sticky_buffer {
    ($register:ident, $name:literal, $desc:literal, $field:ident) => {
        unsafe fn $register() {
            static mut BUF_ID: c_int = 0;

            unsafe extern "C" fn setup(
                de: *mut DetectEngineCtx, s: *mut Signature, _raw: *const c_char,
            ) -> c_int {
                if SCDetectSignatureSetAppProto(s, ALPROTO_OPCUA) != 0 {
                    return -1;
                }
                if SCDetectBufferSetActiveList(de, s, BUF_ID) < 0 {
                    return -1;
                }
                0
            }

            unsafe extern "C" fn get(
                tx: *const c_void, flags: u8, buf: *mut *const u8, len: *mut u32,
            ) -> bool {
                let tx = cast_pointer!(tx, OpcUaTransaction);
                match tx.message(Direction::from(flags)).and_then(|m| m.$field.as_ref()) {
                    Some(s) => {
                        *buf = s.as_ptr();
                        *len = s.len() as u32;
                        true
                    }
                    None => false,
                }
            }

            let kw = SigTableElmtStickyBuffer {
                name: String::from($name),
                desc: String::from($desc),
                url: String::from("/rules/opcua-keywords.html"),
                setup,
            };
            let _ = helper_keyword_register_sticky_buffer(&kw);
            BUF_ID = SCDetectHelperBufferMpmRegister(
                concat!($name, "\0").as_ptr() as *const c_char,
                concat!($desc, "\0").as_ptr() as *const c_char,
                ALPROTO_OPCUA,
                STREAM_TOSERVER | STREAM_TOCLIENT,
                Some(get),
            );
        }
    };
}

uint_keyword!(
    register_msg_type, "opcua.msg_type",
    "match on OPC UA TCP message type (HEL, ACK, ERR, RHE, OPN, MSG, CLO)",
    u8, SCDetectU8Match, SCDetectU8Free,
    |raw| parse_value(raw, &MessageType::ALL.map(|t| (t as u8, t.tag()))),
    |tx, dir| tx.message(dir).map(|m| m.msg_type as u8)
);

uint_keyword!(
    register_service, "opcua.service",
    "match on OPC UA service (request encoding id or name, e.g. Write, Call)",
    u16, SCDetectU16Match, SCDetectU16Free,
    |raw| parse_value(raw, &SERVICES),
    service_of
);

uint_keyword!(
    register_status, "opcua.status",
    "match on OPC UA ServiceResult of a response or ERR code",
    u32, SCDetectU32Match, SCDetectU32Free,
    |raw| parse_value(raw, &[]),
    |tx, dir| tx.message(dir).and_then(|m| m.service_result.or(m.error_code))
);

uint_keyword!(
    register_security_mode, "opcua.security_mode",
    "match on MessageSecurityMode of OpenSecureChannel (None, Sign, SignAndEncrypt)",
    u32, SCDetectU32Match, SCDetectU32Free,
    |raw| parse_value(raw, &SECURITY_MODES),
    |tx, dir| tx.message(dir).and_then(|m| m.security_mode)
);

uint_keyword!(
    register_identity_token, "opcua.identity_token",
    "match on user identity token type of ActivateSession (Anonymous, UserName, X509, Issued)",
    u16, SCDetectU16Match, SCDetectU16Free,
    |raw| parse_value(raw, &IDENTITY_TOKENS),
    |tx, dir| tx.message(dir).and_then(|m| m.identity_token).and_then(|v| u16::try_from(v).ok())
);

sticky_buffer!(
    register_security_policy, "opcua.security_policy",
    "sticky buffer: SecurityPolicyUri of OpenSecureChannel", security_policy
);

sticky_buffer!(
    register_endpoint_url, "opcua.endpoint_url",
    "sticky buffer: EndpointUrl of Hello / ReverseHello", endpoint_url
);

#[no_mangle]
pub unsafe extern "C" fn SCDetectOpcUaRegister() {
    register_msg_type();
    register_service();
    register_status();
    register_security_mode();
    register_identity_token();
    register_security_policy();
    register_endpoint_url();
}
