//! Bounded DER traversal of the certificate set in Authenticode SignedData.
//! Fingerprints cover complete DER X.509 certificates, never the PKCS#7 blob,
//! and say nothing about signature validity, chain trust or signer identity.
use std::io::{Read, Seek};

use super::{FileRange, PeError, Source, u16_at, u32_at};
use crate::hashes::Sha256;

const MAX_CERTIFICATE_BYTES: usize = 4 * 1024 * 1024;
const SIGNED_DATA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateFingerprint {
    pub sha256: String,
    /// Offset of this certificate's DER SEQUENCE in the original PE file.
    pub offset: u64,
}

struct Der<'a> {
    bytes: &'a [u8],
    position: usize,
}
struct Element<'a> {
    tag: u8,
    encoded: &'a [u8],
    body: &'a [u8],
    offset: usize,
}

impl<'a> Der<'a> {
    fn next(&mut self) -> Option<Element<'a>> {
        let start = self.position;
        let tag = *self.bytes.get(start)?;
        if tag & 31 == 31 {
            return None;
        }
        let first = *self.bytes.get(start + 1)?;
        let mut cursor = start + 2;
        let length = if first < 128 {
            usize::from(first)
        } else {
            let count = usize::from(first & 127);
            if count == 0 || count > 4 {
                return None;
            }
            let lengths = self.bytes.get(cursor..cursor.checked_add(count)?)?;
            if lengths[0] == 0 {
                return None;
            }
            cursor += count;
            let mut length = 0usize;
            for &byte in lengths {
                length = length.checked_mul(256)?.checked_add(byte.into())?;
            }
            if length < 128 {
                return None;
            }
            length
        };
        let end = cursor.checked_add(length)?;
        let body = self.bytes.get(cursor..end)?;
        self.position = end;
        Some(Element {
            tag,
            encoded: &self.bytes[start..end],
            body,
            offset: cursor,
        })
    }

    fn tagged(&mut self, tag: u8) -> Option<Element<'a>> {
        self.next().filter(|element| element.tag == tag)
    }
    fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

fn der(bytes: &[u8]) -> Der<'_> {
    Der { bytes, position: 0 }
}

fn fingerprints(bytes: &[u8], base: u64) -> Option<Vec<CertificateFingerprint>> {
    let mut outer = der(bytes);
    let content = outer.tagged(0x30)?;
    if !outer.finished() {
        return None;
    }
    let mut content_fields = der(content.body);
    if content_fields.tagged(6)?.body != SIGNED_DATA_OID {
        return None;
    }
    let wrapper = content_fields.tagged(0xa0)?;
    if !content_fields.finished() {
        return None;
    }
    let mut wrapped = der(wrapper.body);
    let signed = wrapped.tagged(0x30)?;
    if !wrapped.finished() {
        return None;
    }
    let mut fields = der(signed.body);
    fields.tagged(2)?; // version
    fields.tagged(0x31)?; // digestAlgorithms
    fields.tagged(0x30)?; // encapContentInfo
    let mut next = fields.next()?;
    let mut found = Vec::new();
    if next.tag == 0xa0 {
        let set_offset = content.offset + wrapper.offset + signed.offset + next.offset;
        let mut certificates = der(next.body);
        let mut choices = 0;
        while !certificates.finished() {
            if choices == 1024 {
                return None;
            }
            choices += 1;
            let at = certificates.position;
            let certificate = certificates.next()?;
            // Other CertificateChoices (attribute certificates, etc.) are not
            // X.509 certificates and must not match this fingerprint namespace.
            if certificate.tag != 0x30 {
                continue;
            }
            let mut x509 = der(certificate.body);
            x509.tagged(0x30)?; // tbsCertificate
            x509.tagged(0x30)?; // signatureAlgorithm
            x509.tagged(3)?; // signatureValue BIT STRING
            if !x509.finished() {
                return None;
            }
            let mut hash = Sha256::new();
            hash.update(certificate.encoded);
            let sha256 = hash
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            found.push(CertificateFingerprint {
                sha256,
                offset: base + (set_offset + at) as u64,
            });
        }
        next = fields.next()?;
    }
    if next.tag == 0xa1 {
        next = fields.next()?;
    } // optional CRLs
    if next.tag != 0x31 || !fields.finished() {
        return None;
    } // signerInfos
    Some(found)
}

pub(super) fn inspect<R: Read + Seek>(
    source: &mut Source<'_, R>,
    range: FileRange,
) -> Result<(Vec<CertificateFingerprint>, bool), PeError> {
    if range.size > MAX_CERTIFICATE_BYTES as u64 {
        return Err(PeError::limit(
            range.offset,
            "certificate analysis exceeds 4 MiB",
        ));
    }
    let mut bytes = vec![0; range.size as usize];
    source.read_into(range.offset, &mut bytes)?;
    let mut position = 0;
    let mut result = Vec::new();
    let mut complete = true;
    let mut records = 0;
    while position < bytes.len() {
        // Revalidate this buffered snapshot. The source may have changed since
        // the earlier directory validation, even when its length stayed equal.
        let header = bytes.get(position..position + 8).ok_or_else(|| {
            PeError::malformed(
                range.offset + position as u64,
                "truncated certificate record",
            )
        })?;
        let size = u32_at(header, 0) as usize;
        if size < 8 || size > bytes.len() - position || records == 1024 {
            return Err(PeError::malformed(
                range.offset + position as u64,
                "invalid buffered certificate record",
            ));
        }
        records += 1;
        let next_position = position + ((size + 7) & !7);
        if next_position > bytes.len() {
            return Err(PeError::malformed(
                range.offset + position as u64,
                "invalid certificate padding",
            ));
        }
        if u16_at(header, 4) == 0x200 && u16_at(header, 6) == 2 {
            match fingerprints(
                &bytes[position + 8..position + size],
                range.offset + position as u64 + 8,
            ) {
                Some(found) => {
                    if result.len() + found.len() > 1024 {
                        return Err(PeError::limit(
                            range.offset,
                            "certificate fingerprint count exceeded",
                        ));
                    }
                    result.extend(found);
                }
                None => complete = false,
            }
        } else {
            complete = false;
        }
        position = next_position;
    }
    Ok((result, complete))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn der_lengths_are_definite_canonical_and_bounded() {
        for bytes in [
            &[0x30, 0x80][..],
            &[0x30, 0x81, 0x7f],
            &[0x30, 0x82, 0, 0x80],
            &[0x30, 0x85, 1, 2, 3, 4, 5],
            &[0x30, 0x84, 255, 255, 255, 255],
        ] {
            assert!(der(bytes).next().is_none());
        }
        let mut bytes = vec![0x30, 0x81, 0x80];
        bytes.extend([0; 128]);
        assert_eq!(der(&bytes).tagged(0x30).unwrap().body.len(), 128);
    }

    #[test]
    fn buffered_certificate_records_are_validated_independently_of_prior_reads() {
        use std::io::Cursor;
        for bytes in [
            vec![0; 7],
            vec![0; 8],
            [vec![255; 4], vec![0; 4]].concat(),
            [vec![9, 0, 0, 0], vec![0; 5]].concat(),
        ] {
            let mut cursor = Cursor::new(bytes.clone());
            let mut source = Source {
                reader: &mut cursor,
                length: bytes.len() as u64,
                reads: 0,
                names: 0,
                cancelled: &|| false,
            };
            assert!(
                inspect(
                    &mut source,
                    FileRange {
                        offset: 0,
                        size: bytes.len() as u64
                    }
                )
                .is_err()
            );
        }
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag, body.len() as u8];
        assert!(body.len() < 128);
        bytes.extend_from_slice(body);
        bytes
    }
    pub(super) fn fixture() -> (Vec<u8>, Vec<u8>) {
        let certificate = tlv(0x30, &[0x30, 0, 0x30, 0, 3, 1, 0]);
        let mut signed = vec![2, 1, 1, 0x31, 0, 0x30, 0];
        signed.extend(tlv(0xa0, &certificate));
        signed.extend([0x31, 0]);
        let mut content = tlv(6, SIGNED_DATA_OID);
        content.extend(tlv(0xa0, &tlv(0x30, &signed)));
        (tlv(0x30, &content), certificate)
    }
    #[test]
    fn fingerprints_complete_certificate_not_wrapper_or_arbitrary_substrings() {
        let (bytes, certificate) = fixture();
        let found = fingerprints(&bytes, 100).unwrap();
        assert_eq!(found.len(), 1);
        let start = (found[0].offset - 100) as usize;
        assert_eq!(&bytes[start..start + certificate.len()], certificate);
        let mut hash = Sha256::new();
        hash.update(&certificate);
        assert_eq!(
            found[0].sha256,
            hash.finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        for end in 0..bytes.len() {
            assert!(fingerprints(&bytes[..end], 0).is_none());
        }
        let mut changed = bytes.clone();
        changed[1] = 0x80;
        assert!(fingerprints(&changed, 0).is_none());
        assert!(fingerprints(&certificate, 0).is_none());
        for seed in 0..1024usize {
            let mut changed = bytes.clone();
            changed[seed % bytes.len()] ^= seed as u8;
            let _ = fingerprints(&changed, 0);
        }
    }
}
