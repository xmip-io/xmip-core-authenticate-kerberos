//! `aes256-cts-hmac-sha1-96`, RFC 3962 with the RFC 3961 machinery beneath it.
//!
//! Encryption type 18 is AES-256 in CBC mode with ciphertext stealing, keyed
//! by a subkey derived from the ticket's key, with an HMAC-SHA1 truncated to
//! ninety-six bits for integrity. To open a ticket the node derives the two
//! subkeys — Ke for the cipher, Ki for the checksum — from the base key with
//! the key-derivation function (RFC 3961 section 5.1), decrypts the
//! confounder and plaintext, recomputes the checksum and refuses where it
//! does not match. `n`-fold, DK/DR and CBC-CTS are all here, small and
//! tested against the RFC's own vectors; only the one encryption type is
//! implemented, and any other is refused by name where a ticket names it.

use aes::Aes256;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, InvalidLength, KeyInit};
use authenticate::AuthenticateError;
use authenticate::zeroed::Zeroizing;
use codec::digest::{hmac_sha1, pbkdf2_hmac_sha1};

/// `aes256-cts-hmac-sha1-96`, RFC 3962.
pub const AES256_CTS_HMAC_SHA1_96: u32 = 18;
/// The key usage RFC 4120 gives a ticket's `enc-part`.
pub const TICKET_KEY_USAGE: u32 = 2;
/// The key usage RFC 4120 gives an AP-REQ's authenticator, sealed under the
/// ticket's session key.
pub const AUTHENTICATOR_KEY_USAGE: u32 = 11;
/// Bytes in an AES-256 key, and the CBC block size.
const KEY_LENGTH: usize = 32;
const BLOCK: usize = 16;
/// The checksum an etype-18 message carries, truncated to ninety-six bits.
const MAC_LENGTH: usize = 12;

/// Decrypt an etype-18 ciphertext under `base_key` for `usage`, checksum and
/// confounder removed, zeroed as it is dropped.
///
/// # Errors
///
/// Where the ciphertext is too short to hold a confounder and a checksum, or
/// its checksum does not match — the reason names which.
pub fn decrypt(
    base_key: &[u8],
    usage: u32,
    message: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AuthenticateError> {
    let Some((ciphertext, mac)) = message
        .len()
        .checked_sub(MAC_LENGTH)
        .and_then(|at| message.split_at_checked(at))
        .filter(|(ciphertext, _)| ciphertext.len() >= BLOCK)
    else {
        return Err(AuthenticateError::new(
            "the Kerberos ciphertext is too short to hold a confounder and its checksum",
        ));
    };
    let base = cipher(base_key)?;
    let ke = derive(&base, usage, 0xAA);
    let ki = derive(&base, usage, 0x55);
    let mut plaintext = cbc_cts_decrypt(&cipher(&*ke)?, ciphertext)?;

    let checksum = hmac_sha1(&*ki, &plaintext);
    let held = checksum
        .get(..MAC_LENGTH)
        .is_some_and(|truncated| codec::constant_time::equal(truncated, mac));
    if !held {
        return Err(AuthenticateError::new(
            "the Kerberos ticket's checksum does not match: it was not sealed under this key",
        ));
    }
    // The confounder goes, a block the ciphertext was checked to hold; what
    // follows moves to the front of the same buffer, zeroed whole as it is
    // dropped.
    plaintext.drain(..BLOCK);
    Ok(plaintext)
}

/// The base key a password and salt derive to, RFC 3962 section 4:
/// PBKDF2-HMAC-SHA1 to a tentative key, then DK with the string `kerberos`.
/// Both are zeroed as they are dropped.
///
/// # Errors
///
/// Never in practice; the signature is fallible so a caller handles a key
/// that will not initialize a cipher.
pub fn string_to_key(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; KEY_LENGTH]>, AuthenticateError> {
    let mut tentative = Zeroizing::new([0u8; KEY_LENGTH]);
    pbkdf2_hmac_sha1(password, salt, iterations, tentative.as_mut_slice());
    let cipher = cipher(tentative.as_slice())?;
    Ok(derive_from(&cipher, b"kerberos"))
}

fn cipher(key: &[u8]) -> Result<Aes256, AuthenticateError> {
    // The one way a key is refused is its length, which the words say.
    Aes256::new_from_slice(key).map_err(|InvalidLength| {
        AuthenticateError::new("an aes256-cts-hmac-sha1-96 key is thirty-two bytes")
    })
}

/// DK(base, usage as four bytes then `variant`), RFC 3961 section 5.1.
fn derive(base: &Aes256, usage: u32, variant: u8) -> Zeroizing<[u8; KEY_LENGTH]> {
    let [first, second, third, fourth] = usage.to_be_bytes();
    derive_from(base, &[first, second, third, fourth, variant])
}

/// DK(base, constant): DR, a block encrypted after the last, then, for AES,
/// an identity random-to-key. The block is encrypted where it lies and
/// wiped: from the first time on it is a half of the key.
fn derive_from(base: &Aes256, constant: &[u8]) -> Zeroizing<[u8; KEY_LENGTH]> {
    let mut key = Zeroizing::new([0u8; KEY_LENGTH]);
    let mut block = Zeroizing::new(n_fold::<BLOCK>(constant));
    let (blocks, _) = key.as_chunks_mut::<BLOCK>();
    for chunk in blocks {
        base.encrypt_block((&mut *block).into());
        chunk.copy_from_slice(block.as_slice());
    }
    key
}

/// The `n`-fold of `input` to `N` bytes, RFC 3961 section 5.1: `input`
/// repeated, each time rotated thirteen bits further, to the least common
/// multiple of the two lengths, then added up `N` bytes at a time. Only the
/// constants this module names are folded, so an input with no length folds
/// to zeros rather than panic.
fn n_fold<const N: usize>(input: &[u8]) -> [u8; N] {
    const { assert!(N > 0, "a fold is to one byte or more") };
    let mut sum = [0u8; N];
    let Some(length) = N
        .checked_div(gcd(N, input.len()))
        .and_then(|times| times.checked_mul(input.len()))
        .filter(|length| *length > 0)
    else {
        return sum;
    };
    let mut stretched = Vec::with_capacity(length);
    let mut bits = 0usize;
    while stretched.len() < length {
        stretched.extend(rotate_right(input, bits));
        bits = bits.saturating_add(13);
    }
    for chunk in stretched.chunks(N) {
        ones_complement_add(&mut sum, chunk);
    }
    sum
}

/// `input` as a big-endian bit string, rotated right by `bits`: by whole
/// bytes first, then each byte taking the low bits of the one before it,
/// the first the last's.
fn rotate_right(input: &[u8], bits: usize) -> Vec<u8> {
    let mut out = input.to_vec();
    let Some(shift) = input
        .len()
        .checked_mul(8)
        .and_then(|total| bits.checked_rem(total))
    else {
        return out;
    };
    out.rotate_right(shift / 8);
    let Ok(rest) = u32::try_from(shift % 8) else {
        return out;
    };
    let mut before = out.last().copied().unwrap_or_default();
    for byte in &mut out {
        let [_, shifted] = u16::from_be_bytes([before, *byte])
            .wrapping_shr(rest)
            .to_be_bytes();
        before = *byte;
        *byte = shifted;
    }
    out
}

/// Add `addend` to `sum` with end-around carry, both big-endian.
fn ones_complement_add(sum: &mut [u8], addend: &[u8]) {
    // Two bytes and a carry come to 511 at most: wrapping never wraps.
    let mut carry = 0u16;
    for (byte, other) in sum.iter_mut().zip(addend).rev() {
        let [high, low] = u16::from(*byte)
            .wrapping_add(u16::from(*other))
            .wrapping_add(carry)
            .to_be_bytes();
        *byte = low;
        carry = u16::from(high);
    }
    while carry != 0 {
        for byte in sum.iter_mut().rev() {
            let [high, low] = u16::from(*byte).wrapping_add(carry).to_be_bytes();
            *byte = low;
            carry = u16::from(high);
            if carry == 0 {
                break;
            }
        }
    }
}

const fn gcd(mut a: usize, mut b: usize) -> usize {
    while let Some(rest) = a.checked_rem(b) {
        (a, b) = (b, rest);
    }
    a
}

fn aes_decrypt_block(cipher: &Aes256, block: &[u8; BLOCK]) -> [u8; BLOCK] {
    let mut buffer = Array::from(*block);
    cipher.decrypt_block(&mut buffer);
    buffer.into()
}

fn xor(a: [u8; BLOCK], b: &[u8]) -> [u8; BLOCK] {
    let mut out = a;
    for (byte, other) in out.iter_mut().zip(b) {
        *byte ^= other;
    }
    out
}

/// CBC decryption with ciphertext stealing, RFC 3962, IV of zero, into a
/// buffer zeroed as it is dropped.
fn cbc_cts_decrypt(cipher: &Aes256, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthenticateError> {
    if let Ok(block) = <&[u8; BLOCK]>::try_from(data) {
        return Ok(Zeroizing::new(aes_decrypt_block(cipher, block).to_vec()));
    }

    // Every block but the last two in order; the last, short or whole, was
    // sent before the one ahead of it, whose decryption lends it its tail.
    let (before, penultimate, last) = match data.as_chunks::<BLOCK>() {
        ([before @ .., penultimate, last], []) => (before, penultimate, last.as_slice()),
        ([before @ .., penultimate], tail) if !tail.is_empty() => (before, penultimate, tail),
        _ => {
            return Err(AuthenticateError::new(
                "the Kerberos ciphertext is shorter than one block",
            ));
        }
    };

    let mut second_to_last = aes_decrypt_block(cipher, penultimate);
    second_to_last
        .get_mut(..last.len())
        .ok_or_else(|| AuthenticateError::new("the Kerberos ciphertext's last block is too long"))?
        .copy_from_slice(last);

    let mut previous = [0u8; BLOCK];
    // A block more than the data at most, so the buffer never moves.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(data.len().saturating_add(BLOCK)));
    for block in before.iter().chain([&second_to_last, penultimate]) {
        plaintext.extend_from_slice(&xor(aes_decrypt_block(cipher, block), &previous));
        previous = *block;
    }
    plaintext.truncate(data.len());
    Ok(plaintext)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The inverse of [`cbc_cts_decrypt`], to mint a ticket in a test.
    fn cbc_cts_encrypt(cipher: &Aes256, plaintext: &[u8]) -> Vec<u8> {
        let length = plaintext.len();
        let encrypt = |block: [u8; BLOCK]| {
            let mut buffer = Array::from(block);
            cipher.encrypt_block(&mut buffer);
            <[u8; BLOCK]>::from(buffer)
        };
        if length == BLOCK {
            return encrypt(
                plaintext
                    .try_into()
                    .expect("a plaintext of one block should be sixteen bytes"),
            )
            .to_vec();
        }
        let blocks = length.div_ceil(BLOCK);
        let last = if length.is_multiple_of(BLOCK) {
            BLOCK
        } else {
            length % BLOCK
        };
        let mut encrypted: Vec<[u8; BLOCK]> = Vec::with_capacity(blocks);
        let mut previous = [0u8; BLOCK];
        for index in 0..blocks {
            let mut block = [0u8; BLOCK];
            let start = index * BLOCK;
            let end = (start + BLOCK).min(length);
            block[..end - start].copy_from_slice(&plaintext[start..end]);
            let cipher_block = encrypt(xor(block, &previous));
            encrypted.push(cipher_block);
            previous = cipher_block;
        }
        let mut out = Vec::with_capacity(length);
        for block in &encrypted[..blocks - 2] {
            out.extend_from_slice(block);
        }
        out.extend_from_slice(&encrypted[blocks - 1]);
        out.extend_from_slice(&encrypted[blocks - 2][..last]);
        out
    }

    /// Seal a plaintext as an etype-18 message would be, for a test ticket.
    pub(crate) fn encrypt(
        base_key: &[u8],
        usage: u32,
        confounder: [u8; 16],
        data: &[u8],
    ) -> Vec<u8> {
        let cipher = cipher(base_key).expect("the test's key should be thirty-two bytes");
        let ke = derive(&cipher, usage, 0xAA);
        let ki = derive(&cipher, usage, 0x55);
        let mut plaintext = Vec::with_capacity(confounder.len() + data.len());
        plaintext.extend_from_slice(&confounder);
        plaintext.extend_from_slice(data);
        let ke = super::cipher(ke.as_slice()).expect("Ke should be thirty-two bytes");
        let mut message = cbc_cts_encrypt(&ke, &plaintext);
        message.extend_from_slice(&hmac_sha1(ki.as_slice(), &plaintext)[..MAC_LENGTH]);
        message
    }

    #[test]
    fn n_fold_matches_the_rfc_3961_vector() {
        // RFC 3961 Appendix A: 64-fold("012345") = be072631276b1955.
        assert_eq!(
            codec::hex::encode(&n_fold::<8>(b"012345")),
            "be072631276b1955"
        );
        // 56-fold("password") = 78a07b6caf85fa.
        assert_eq!(
            codec::hex::encode(&n_fold::<7>(b"password")),
            "78a07b6caf85fa"
        );
    }

    #[test]
    fn ciphertext_stealing_is_its_own_inverse_at_every_length() {
        let cipher = cipher(&[7u8; 32]).expect("the test's key should be thirty-two bytes");
        for length in [16usize, 17, 31, 32, 33, 48, 61] {
            let plaintext = Vec::from_fn(length, |byte| u8::try_from(byte).unwrap_or(0));
            let ciphertext = cbc_cts_encrypt(&cipher, &plaintext);

            assert_eq!(ciphertext.len(), length);
            assert_eq!(
                *cbc_cts_decrypt(&cipher, &ciphertext).expect("the ciphertext should decrypt"),
                plaintext
            );
        }
    }

    #[test]
    fn a_message_sealed_under_a_key_decrypts_under_the_same_key() {
        let key = [9u8; 32];
        let message = encrypt(&key, TICKET_KEY_USAGE, [3u8; 16], b"the sealed ticket part");

        let plaintext = decrypt(&key, TICKET_KEY_USAGE, &message)
            .expect("a message should decrypt under the key it was sealed under");

        assert_eq!(*plaintext, b"the sealed ticket part");
    }

    #[test]
    fn a_message_sealed_under_another_key_fails_its_checksum() {
        let message = encrypt(&[9u8; 32], TICKET_KEY_USAGE, [3u8; 16], b"secret");

        let failure = decrypt(&[1u8; 32], TICKET_KEY_USAGE, &message)
            .expect_err("a message sealed under another key should be refused");

        assert!(failure.message.contains("checksum does not match"));
    }

    #[test]
    fn a_password_and_salt_derive_a_thirty_two_byte_key() {
        let derived = |password: &[u8]| {
            string_to_key(password, b"EXAMPLE.COMalice", 4096)
                .expect("a password and salt should derive a key")
        };
        let key = derived(b"correct horse");
        let same = derived(b"correct horse");
        let other = derived(b"battery staple");

        assert_eq!(key.len(), 32);
        assert_eq!(key, same);
        assert_ne!(key, other);
    }
}
