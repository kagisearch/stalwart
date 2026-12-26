/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use crate::message::index::subject::{search_subject, search_subject_query};
use nlp::{
    language::{Language, stopwords::STOP_WORDS},
    tokenizers::word::has_alnum_run,
};
use std::borrow::Cow;
use store::search::{EmailSearchField, SearchFilter};

const MAX_TEXT_TOKENS: usize = 8;

/// Pieces of English contractions that are on the stop word list, but that
/// PostgreSQL indexes. Some are words of their own, like "won" or "haven".
const INDEXED_CONTRACTIONS: &[&str] = &[
    "ain", "aren", "couldn", "d", "didn", "doesn", "hadn", "hasn", "haven", "isn", "ll", "m", "ma",
    "mightn", "mustn", "needn", "o", "re", "shan", "shouldn", "ve", "wasn", "weren", "won",
    "wouldn", "y",
];

pub(super) fn strip_subject_prefix(text: &str) -> Cow<'_, str> {
    let trimmed = text.trim();
    let quoted = trimmed
        .chars()
        .next()
        .filter(|quote| matches!(quote, '"' | '\''))
        .and_then(|quote| {
            trimmed
                .strip_prefix(quote)?
                .strip_suffix(quote)
                .map(|inner| (quote, inner))
        });
    match quoted {
        Some((quote, inner)) => match search_subject(inner) {
            Cow::Borrowed(name) if name.is_empty() || name.len() == inner.len() => {
                Cow::Borrowed(text)
            }
            name => Cow::Owned(format!("{quote}{name}{quote}")),
        },
        None => search_subject_query(trimmed),
    }
}

pub(super) fn push_text(filters: &mut Vec<SearchFilter>, text: &str, language: Language) {
    let tokens = TextTokens { rest: text }.filter(|token| has_alnum_run(token));
    let mut words = tokens
        .clone()
        .filter(|token| !is_stop_word(token, language))
        .peekable();
    if words.peek().is_some() {
        push_tokens(filters, words, text, language);
    } else {
        push_tokens(filters, tokens, text, language);
    }
}

/// Whether the index may have left this word out of a message. Every token has
/// to match, so requiring such a word hides the messages that contain it.
fn is_stop_word(token: &str, language: Language) -> bool {
    let is_quoted = token.len() > 1
        && ['"', '\'']
            .iter()
            .any(|&quote| token.starts_with(quote) && token.ends_with(quote));
    if is_quoted || token.ends_with('*') {
        return false;
    }
    let word = token
        .trim_matches(|ch: char| !ch.is_alphanumeric())
        .to_lowercase();
    // The index splits a contraction, as in "don't", at its apostrophe
    word.split(['\'', '\u{2019}']).all(|part| {
        [language, Language::English]
            .into_iter()
            .any(|language| is_stop_word_of(part, language))
    })
}

fn is_stop_word_of(word: &str, language: Language) -> bool {
    if language == Language::English && INDEXED_CONTRACTIONS.contains(&word) {
        return false;
    }
    STOP_WORDS
        .get(language as usize)
        .copied()
        .flatten()
        .is_some_and(|is_stop_word| is_stop_word(word))
}

fn push_tokens<'x>(
    filters: &mut Vec<SearchFilter>,
    mut tokens: impl Iterator<Item = &'x str>,
    text: &str,
    language: Language,
) {
    let Some(first) = tokens.next() else {
        push_text_fields(filters, text, language);
        return;
    };
    let Some(second) = tokens.next() else {
        push_text_fields(filters, first, language);
        return;
    };

    filters.push(SearchFilter::And);
    push_text_fields(filters, first, language);
    push_text_fields(filters, second, language);
    for token in tokens.take(MAX_TEXT_TOKENS - 2) {
        push_text_fields(filters, token, language);
    }
    filters.push(SearchFilter::End);
}

fn push_text_fields(filters: &mut Vec<SearchFilter>, text: &str, language: Language) {
    filters.extend([
        SearchFilter::Or,
        SearchFilter::has_text(EmailSearchField::From, text, Language::None),
        SearchFilter::has_text(EmailSearchField::To, text, Language::None),
        SearchFilter::has_text(EmailSearchField::Cc, text, Language::None),
        SearchFilter::has_text(EmailSearchField::Bcc, text, Language::None),
        SearchFilter::has_text(EmailSearchField::Subject, text, language),
        SearchFilter::has_text(EmailSearchField::Body, text, language),
        SearchFilter::has_text(EmailSearchField::Attachment, text, language),
        SearchFilter::End,
    ]);
}

#[derive(Clone)]
struct TextTokens<'x> {
    rest: &'x str,
}

impl<'x> Iterator for TextTokens<'x> {
    type Item = &'x str;

    fn next(&mut self) -> Option<&'x str> {
        let text = self.rest.trim_start();
        let quote = text.chars().next()?;
        let (token, rest) = matches!(quote, '"' | '\'')
            .then(|| split_phrase(text, quote))
            .flatten()
            .unwrap_or_else(|| text.split_once(char::is_whitespace).unwrap_or((text, "")));
        self.rest = rest;
        Some(token)
    }
}

fn split_phrase(text: &str, quote: char) -> Option<(&str, &str)> {
    let body = text.strip_prefix(quote)?;
    body.match_indices(quote).find_map(|(pos, _)| {
        let (phrase, rest) = text.split_at_checked(pos + 2)?;
        rest.chars()
            .next()
            .is_none_or(char::is_whitespace)
            .then_some((phrase, rest))
    })
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../../stalwart-tests/unit/email/src/message/query/text/tests.rs"]
mod tests;
