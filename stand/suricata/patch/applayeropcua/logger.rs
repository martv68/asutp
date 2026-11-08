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

//! EVE-лог: запись `"opcua": {...}` на каждую транзакцию.

use super::opcua::OpcUaTransaction;
use super::parser::{name_of, Message, IDENTITY_TOKENS, SECURITY_MODES, SERVICES};
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std::os::raw::c_void;

fn hex(code: u32) -> String {
    format!("0x{:08x}", code)
}

/// Имя из таблицы или `unknown-<номер>`.
fn named<T: PartialEq + Copy + std::fmt::Display>(table: &[(T, &'static str)], v: T) -> String {
    name_of(table, v).map(String::from).unwrap_or_else(|| format!("unknown-{}", v))
}

fn log_message(msg: &Message, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.set_string("msg_type", msg.msg_type.tag())?;
    js.set_string("chunk_type", &(msg.chunk_type as char).to_string())?;
    js.set_uint("size", msg.size)?;

    if let Some(h) = msg.hello {
        js.set_uint("protocol_version", h.protocol_version)?;
        js.set_uint("receive_buffer_size", h.receive_buffer_size)?;
        js.set_uint("send_buffer_size", h.send_buffer_size)?;
        js.set_uint("max_message_size", h.max_message_size)?;
        js.set_uint("max_chunk_count", h.max_chunk_count)?;
    }
    if let Some(ref s) = msg.endpoint_url {
        js.set_string("endpoint_url", s)?;
    }
    if let Some(ref s) = msg.server_uri {
        js.set_string("server_uri", s)?;
    }
    if let Some(code) = msg.error_code {
        js.set_string("error_code", &hex(code))?;
    }
    if let Some(ref s) = msg.error_reason {
        js.set_string("error_reason", s)?;
    }

    if let Some(v) = msg.channel_id {
        js.set_uint("channel_id", v)?;
    }
    if let Some(v) = msg.token_id {
        js.set_uint("token_id", v)?;
    }
    if let Some(ref s) = msg.security_policy {
        js.set_string("security_policy", s)?;
    }
    if let Some(v) = msg.security_mode {
        js.set_string("security_mode", &named(&SECURITY_MODES, v))?;
    }
    if let Some(v) = msg.sequence_number {
        js.set_uint("sequence_number", v)?;
    }
    if let Some(v) = msg.request_id {
        js.set_uint("request_id", v)?;
    }

    if let Some(v) = msg.type_id {
        js.set_uint("type_id", v)?;
        match msg.service {
            Some(s) => js.set_string("service", &named(&SERVICES, s))?,
            None => js.set_string("service", &format!("unknown-{}", v))?,
        };
        js.set_string("kind", if msg.is_response { "response" } else { "request" })?;
    }
    if let Some(v) = msg.request_handle {
        js.set_uint("request_handle", v)?;
    }
    if let Some(v) = msg.service_result {
        js.set_string("service_result", &hex(v))?;
    }
    if let Some(v) = msg.identity_token {
        let name = match u16::try_from(v) {
            Ok(id) => named(&IDENTITY_TOKENS, id),
            Err(_) => format!("unknown-{}", v),
        };
        js.set_string("identity_token", &name)?;
    }
    Ok(())
}

fn log_opcua(tx: &OpcUaTransaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("opcua")?;

    // Сводка транзакции, затем обе стороны целиком.
    if let Some(m) = tx.request.as_ref().or(tx.response.as_ref()) {
        js.set_string("msg_type", m.msg_type.tag())?;
        if let Some(v) = m.channel_id {
            js.set_uint("channel_id", v)?;
        }
        if let Some(v) = m.request_id {
            js.set_uint("request_id", v)?;
        }
    }
    if let Some(service) = tx.service() {
        js.set_string("service", &named(&SERVICES, service))?;
    }
    if let Some(ref r) = tx.response {
        if let Some(code) = r.service_result.or(r.error_code) {
            js.set_string("status", &hex(code))?;
        }
    }

    if let Some(ref r) = tx.request {
        js.open_object("request")?;
        log_message(r, js)?;
        js.close()?;
    }
    if let Some(ref r) = tx.response {
        js.open_object("response")?;
        log_message(r, js)?;
        js.close()?;
    }
    js.close()?;
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn SCOpcUaLoggerLog(tx: *const c_void, js: *mut c_void) -> bool {
    let tx = cast_pointer!(tx, OpcUaTransaction);
    let js = cast_pointer!(js, JsonBuilder);
    // Транзакция только с событием (битый заголовок) — сообщений нет, запись не нужна.
    if tx.request.is_none() && tx.response.is_none() {
        return false;
    }
    log_opcua(tx, js).is_ok()
}
