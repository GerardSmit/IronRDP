use std::borrow::Cow;

use ironrdp_core::WriteBuf;
use ironrdp_pdu::crypto::standard_security::SecurityContext;

use crate::{ConnectorError, ConnectorErrorExt as _, ConnectorResult, Written};

/// Runs one sequence step with Standard RDP Security applied to its input and output.
///
/// The input frame is decrypted before `step` sees it, and every frame `step` appends to `output`
/// is encrypted. `output_has_security_header` tells whether the PDUs `step` produces already carry
/// their own security header, like the Client Info and licensing PDUs do. Without a
/// `security` context the step runs untouched.
pub(crate) fn step_with_security(
    security: Option<&SecurityContext>,
    output_has_security_header: bool,
    input: &[u8],
    output: &mut WriteBuf,
    step: impl FnOnce(&[u8], &mut WriteBuf) -> ConnectorResult<Written>,
) -> ConnectorResult<Written> {
    let Some(security) = security else {
        return step(input, output);
    };

    let input = if input.is_empty() {
        Cow::Borrowed(input)
    } else {
        security
            .unseal_frame(input)
            .map_err(|source| ConnectorError::custom("standard RDP security", source))?
    };

    let start = output.filled_len();
    let written = step(&input, output)?;

    match written {
        Written::Nothing => Ok(written),
        Written::Size(_) => seal_output(security, output_has_security_header, start, output),
    }
}

/// Encrypts the frames written to `output` since `start`.
pub(crate) fn seal_output(
    security: &SecurityContext,
    output_has_security_header: bool,
    start: usize,
    output: &mut WriteBuf,
) -> ConnectorResult<Written> {
    let (prefix, sealed) = {
        let filled = output.filled();
        let sealed = security
            .seal_frames(&filled[start..], output_has_security_header)
            .map_err(|source| ConnectorError::custom("standard RDP security", source))?;

        (filled[..start].to_vec(), sealed)
    };

    output.clear();
    output.write_slice(&prefix);
    output.write_slice(&sealed);

    Written::from_size(sealed.len())
}
