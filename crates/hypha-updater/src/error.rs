use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateErrorKind {
    MetadataUnavailable,
    Expired,
    PublicationInFuture,
    Integrity,
}

#[derive(Debug)]
pub(crate) struct UpdateError {
    kind: Option<UpdateErrorKind>,
    message: String,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpdateError {}

pub(crate) fn error(kind: UpdateErrorKind, message: impl Into<String>) -> anyhow::Error {
    UpdateError {
        kind: Some(kind),
        message: message.into(),
    }
    .into()
}

pub fn update_error_kind(error: &anyhow::Error) -> Option<UpdateErrorKind> {
    error
        .downcast_ref::<UpdateError>()
        .and_then(|error| error.kind)
}

pub(crate) fn attempts_failed(context: &str, errors: Vec<anyhow::Error>) -> anyhow::Error {
    // Prefer a verification failure to a download error from an alternate mirror.
    let kind = [
        UpdateErrorKind::Integrity,
        UpdateErrorKind::Expired,
        UpdateErrorKind::PublicationInFuture,
    ]
    .into_iter()
    .find(|kind| {
        errors
            .iter()
            .any(|error| update_error_kind(error) == Some(*kind))
    })
    .or_else(|| {
        (!errors.is_empty()
            && errors.iter().all(|error| {
                update_error_kind(error) == Some(UpdateErrorKind::MetadataUnavailable)
            }))
        .then_some(UpdateErrorKind::MetadataUnavailable)
    });
    let details = errors
        .into_iter()
        .map(|error| format!("{error:#}"))
        .collect::<Vec<_>>()
        .join("; ");
    UpdateError {
        kind,
        message: format!("{context}: {details}"),
    }
    .into()
}
