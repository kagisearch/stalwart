/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::{
    Context, Sieve,
    bytecode::ops,
    compiler::grammar::Comparator,
    runtime::{RuntimeError, tests::test_header::MimeOptsRef},
};
use mail_parser::{HeaderName, PartId};
use std::borrow::Cow;

impl<'x> Context<'x> {
    pub(crate) fn exec_addheader(
        &mut self,
        script: &'x Sieve<'x>,
        add: &ops::AddHeader,
    ) -> Result<(), RuntimeError> {
        let header_name_ = self.eval_value(script, add.field_name)?;
        let header_name_ = header_name_.to_string();
        let mut header_name = String::with_capacity(header_name_.len());

        for ch in header_name_.chars() {
            if ch.is_alphanumeric() || ch == '-' {
                header_name.push(ch);
            }
        }

        if !header_name.is_empty()
            && let Some(header_name) = HeaderName::parse(self.alloc_string(header_name))
            && !self.runtime.is_protected_header(&header_name)
        {
            let header_value = self.alloc_string(
                self.eval_value(script, add.value)?
                    .to_string()
                    .as_ref()
                    .remove_crlf(self.runtime.max_header_size),
            );
            self.has_changes = true;
            self.insert_header(self.part, header_name, header_value, add.last);
        }

        Ok(())
    }

    pub(crate) fn exec_deleteheader(
        &mut self,
        script: &'x Sieve<'x>,
        delete: &ops::DeleteHeader,
    ) -> Result<(), RuntimeError> {
        let header_name_ = self.eval_value(script, delete.field_name)?;
        let header_name_ = header_name_.to_string();
        let Some(header_name) = HeaderName::parse(header_name_.as_ref()) else {
            return Ok(());
        };
        let value_patterns = self.eval_keys(script, delete.value_patterns)?;
        let comparator = Comparator::from_code(delete.comparator);
        let match_type = delete.match_type.match_type();
        let mut deleted_headers = Vec::new();
        let mut deleted_bytes = 0;
        let mut error = None;

        if self.runtime.is_protected_header(&header_name) {
            return Ok(());
        }

        let mut meter = self.scan_meter(value_patterns.len());
        self.find_headers(
            &[header_name],
            delete.index,
            delete.mime_anychild,
            &mut meter,
            |header, part_id| {
                if !value_patterns.is_empty() {
                    let did_match = self.find_header_values(header, &MimeOptsRef::None, |value| {
                        for key in &value_patterns {
                            match self.key_matches(
                                script,
                                &comparator,
                                &match_type,
                                key,
                                value,
                                &mut Vec::new(),
                            ) {
                                Ok(true) => return true,
                                Ok(false) => (),
                                Err(err) => {
                                    error = Some(err);
                                    return true;
                                }
                            }
                        }
                        false
                    });

                    if error.is_some() {
                        return true;
                    }
                    if !did_match {
                        return false;
                    }
                }

                deleted_bytes += header.len();
                deleted_headers.push((part_id, header));

                false
            },
        );
        self.settle_scan(meter)?;

        if let Some(err) = error {
            return Err(err);
        }

        if !deleted_headers.is_empty() {
            self.has_changes = true;
            for (part_id, deleted) in deleted_headers {
                if let Some(part) = self.message.part(part_id) {
                    self.edits
                        .headers_mut(part)
                        .retain(|header| !header.same(&deleted));
                }
            }
        }

        self.message_size = self.message_size.saturating_sub(deleted_bytes);
        Ok(())
    }

    pub(crate) fn insert_header(
        &mut self,
        part_id: PartId,
        header_name: HeaderName<'x>,
        header_value: &'x str,
        last: bool,
    ) {
        let Some(part) = self.message.part(part_id) else {
            return;
        };
        let header = self.add_header(header_name, header_value);
        self.message_size += header.len();
        let headers = self.edits.headers_mut(part);
        if last {
            headers.push(header);
        } else {
            headers.insert(0, header);
        }
    }
}

pub(crate) trait RemoveCrLf {
    fn remove_crlf(&self, max_len: usize) -> String;
}

impl RemoveCrLf for &str {
    fn remove_crlf(&self, max_len: usize) -> String {
        let mut header_value = String::with_capacity(self.len());
        for ch in self.chars() {
            if !['\n', '\r'].contains(&ch) {
                if header_value.len() + ch.len_utf8() <= max_len {
                    header_value.push(ch);
                } else {
                    return header_value;
                }
            }
        }
        header_value
    }
}

/// FORK: a header value with no line break left in it, as a line break would
/// end the header line and let the rest of the value start a header of its
/// own. A fold (a line break followed by a space or tab) unfolds as a reader
/// would unfold it, any other line break becomes a space, and one at the end
/// is dropped.
pub(crate) fn unfold_value(value: &str) -> Cow<'_, str> {
    if !value.contains(['\r', '\n']) {
        return Cow::Borrowed(value);
    }
    let mut unfolded = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if matches!(ch, '\r' | '\n') {
            while chars.next_if(|ch| matches!(ch, '\r' | '\n')).is_some() {}
            if chars.peek().is_some_and(|ch| !matches!(ch, ' ' | '\t')) {
                unfolded.push(' ');
            }
        } else {
            unfolded.push(ch);
        }
    }
    Cow::Owned(unfolded)
}

/// FORK: writes a header value with [`unfold_value`].
pub(crate) fn write_header_value(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(unfold_value(value).as_bytes());
}
