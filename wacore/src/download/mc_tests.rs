//! WF12: incremental media crypto on a caller's own I/O.
//!
//! Decryption is `MediaDecryptStream` (upstream 7210fb3d's, backported): the
//! ciphertext pushed in chunks of any size, the plaintext written as it is
//! released, everything checked at `finish`. Encryption needs no patch: the
//! base's `upload::MediaEncryptor` is already incremental, and the test below
//! holds it to the `Read`/`Write` encryptor byte for byte.
//!
//! The reference for the stream's plaintext is the buffered decryption
//! (`verify_and_decrypt`), a separate implementation that authenticates the
//! whole payload before it decrypts any of it. Chunk sizes come from a seeded
//! generator, so every run feeds the same chunks.

use std::io::Cursor;

use super::*;
use crate::upload::{MediaEncryptor, encrypt_media, encrypt_media_streaming_with_key};

/// SplitMix64: the chunk sizes, the same on every run.
struct Chunks(u64);

impl Chunks {
    fn next(&mut self, max: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        1 + (z % max as u64) as usize
    }

    /// `data` cut at sizes from 1 to `max`.
    fn split<'a>(&mut self, mut data: &'a [u8], max: usize) -> Vec<&'a [u8]> {
        let mut chunks = Vec::new();
        while !data.is_empty() {
            let (chunk, rest) = data.split_at(self.next(max).min(data.len()));
            chunks.push(chunk);
            data = rest;
        }
        chunks
    }
}

/// Plaintext that differs from byte to byte, so a misplaced block shows.
fn plaintext(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
}

/// What a stream given `chunks` writes before `finish`, and what `finish` answers.
fn stream(
    chunks: &[&[u8]],
    media_key: &[u8],
    media_type: MediaType,
    enc_sha256: Option<&[u8]>,
    sha256: Option<&[u8]>,
) -> (
    Vec<u8>,
    usize,
    std::result::Result<u64, MediaDecryptionError>,
) {
    let mut output = Vec::new();
    let mut stream = MediaDecryptStream::new(
        media_key,
        media_type,
        enc_sha256.is_some(),
        sha256.is_some(),
    )
    .expect("a 32-byte media key");
    for chunk in chunks {
        stream
            .push(chunk, &mut output)
            .expect("pushing never authenticates, so it can't fail on media");
    }
    let released = output.len();
    let result = stream.finish(enc_sha256, sha256, &mut output);
    (output, released, result)
}

const MEDIA_TYPES: [MediaType; 4] = [
    MediaType::Image,
    MediaType::Video,
    MediaType::Audio,
    MediaType::Document,
];

#[test]
fn decryptor_matches_reader_api() {
    let mut chunks = Chunks(0x5EED_0001);
    for len in [
        0, 1, 15, 16, 17, 63, 64, 65, 8191, 8192, 8193, 20_000, 100_003,
    ] {
        for media_type in MEDIA_TYPES {
            let plain = plaintext(len);
            let encrypted = encrypt_media(&plain, media_type).expect("encrypts");
            let ciphertext = &encrypted.data_to_upload;
            let buffered =
                DownloadUtils::verify_and_decrypt(ciphertext, &encrypted.media_key, media_type)
                    .expect("the buffered decryption authenticates it");
            assert_eq!(buffered, plain);

            let mut read = Vec::new();
            let written = DownloadUtils::decrypt_stream_to_writer_with_hashes(
                Cursor::new(ciphertext),
                &encrypted.media_key,
                media_type,
                Some(&encrypted.file_enc_sha256),
                Some(&encrypted.file_sha256),
                &mut read,
            )
            .expect("the reader API authenticates it");
            assert_eq!(written, len as u64);
            assert_eq!(read, plain);

            for max in [1, 7, 100, 4096, 70_000] {
                let (output, released, result) = stream(
                    &chunks.split(ciphertext, max),
                    &encrypted.media_key,
                    media_type,
                    Some(&encrypted.file_enc_sha256),
                    Some(&encrypted.file_sha256),
                );
                assert_eq!(result.expect("the stream authenticates it"), len as u64);
                assert_eq!(output, plain, "{len} bytes in chunks up to {max}");
                // Everything but the withheld tail and one partial SHA-256
                // block was released before `finish`.
                assert!(
                    released + WITHHELD + SHA256_BLOCK_SIZE > ciphertext.len(),
                    "{len} bytes in chunks up to {max}: {released} released before finish"
                );
            }
        }
    }
}

#[test]
fn encryptor_matches_streaming_encrypt() {
    let mut chunks = Chunks(0x5EED_0002);
    let media_key = [0x42; 32];
    for len in [0, 1, 16, 4095, 70_000, 200_001] {
        for (media_type, sidecar) in [(MediaType::Image, false), (MediaType::Video, true)] {
            let plain = plaintext(len);
            let mut streamed = Vec::new();
            let reference = encrypt_media_streaming_with_key(
                Cursor::new(&plain),
                &mut streamed,
                media_type,
                Some(&media_key),
                Some(sidecar),
            )
            .expect("encrypts");

            for max in [1, 100, 65_536] {
                let mut encryptor =
                    MediaEncryptor::with_key_and_sidecar(media_key, media_type, sidecar)
                        .expect("a 32-byte media key");
                let mut incremental = Vec::new();
                for chunk in chunks.split(&plain, max) {
                    encryptor.update(chunk, &mut incremental);
                }
                let info = encryptor.finalize(&mut incremental).expect("finalizes");
                assert_eq!(incremental, streamed, "{len} bytes in chunks up to {max}");
                assert_eq!(info.file_sha256, reference.file_sha256);
                assert_eq!(info.file_enc_sha256, reference.file_enc_sha256);
                assert_eq!(info.file_length, reference.file_length);
                assert_eq!(info.streaming_sidecar, reference.streaming_sidecar);
                assert_eq!(info.media_key, media_key);
            }
        }
    }
}

#[test]
fn bad_mac_fails_at_finish() {
    let mut chunks = Chunks(0x5EED_0003);
    let plain = plaintext(30_000);
    let encrypted = encrypt_media(&plain, MediaType::Video).expect("encrypts");
    let last = encrypted.data_to_upload.len() - 1;
    // A flipped bit in the MAC itself, and one in the ciphertext it covers.
    for flipped in [last, last - MEDIA_MAC_SIZE, 100] {
        let mut ciphertext = encrypted.data_to_upload.clone();
        ciphertext[flipped] ^= 0x01;
        let (_, _, result) = stream(
            &chunks.split(&ciphertext, 5000),
            &encrypted.media_key,
            MediaType::Video,
            None,
            None,
        );
        assert!(
            matches!(result, Err(MediaDecryptionError::InvalidMac)),
            "byte {flipped}: {result:?}"
        );
    }
    // The key of another media type derives another MAC key.
    let (_, _, result) = stream(
        &[&encrypted.data_to_upload],
        &encrypted.media_key,
        MediaType::Image,
        None,
        None,
    );
    assert!(matches!(result, Err(MediaDecryptionError::InvalidMac)));
}

#[test]
fn bad_file_hash_fails_at_finish() {
    let plain = plaintext(10_000);
    let encrypted = encrypt_media(&plain, MediaType::Document).expect("encrypts");
    let chunks = [&encrypted.data_to_upload[..]];
    let wrong = [0u8; 32];

    let (_, _, result) = stream(
        &chunks,
        &encrypted.media_key,
        MediaType::Document,
        Some(&wrong),
        Some(&encrypted.file_sha256),
    );
    assert!(
        matches!(result, Err(MediaDecryptionError::EncryptedSha256Mismatch)),
        "{result:?}"
    );

    let (output, _, result) = stream(
        &chunks,
        &encrypted.media_key,
        MediaType::Document,
        Some(&encrypted.file_enc_sha256),
        Some(&wrong),
    );
    assert!(
        matches!(result, Err(MediaDecryptionError::PlaintextSha256Mismatch)),
        "{result:?}"
    );
    // The plaintext itself was right; only the hash it was checked against wasn't.
    assert_eq!(output, plain);

    // A stream that wasn't asked to hash the plaintext can't check it.
    let (_, _, result) = stream(
        &chunks,
        &encrypted.media_key,
        MediaType::Document,
        None,
        None,
    );
    assert_eq!(result.expect("only the MAC is checked"), plain.len() as u64);
}

#[test]
fn truncated_stream_fails_at_finish() {
    let encrypted = encrypt_media(&plaintext(5000), MediaType::Image).expect("encrypts");
    let ciphertext = &encrypted.data_to_upload;
    for cut in [1, AES_BLOCK_SIZE] {
        let (_, _, result) = stream(
            &[&ciphertext[..ciphertext.len() - cut]],
            &encrypted.media_key,
            MediaType::Image,
            None,
            None,
        );
        let expected_size_error = cut % AES_BLOCK_SIZE != 0;
        assert!(
            if expected_size_error {
                matches!(result, Err(MediaDecryptionError::InvalidFinalMediaSize))
            } else {
                matches!(result, Err(MediaDecryptionError::InvalidMac))
            },
            "{cut} bytes short: {result:?}"
        );
    }
    let (_, _, result) = stream(
        &[&ciphertext[..WITHHELD - 1]],
        &encrypted.media_key,
        MediaType::Image,
        None,
        None,
    );
    assert!(matches!(
        result,
        Err(MediaDecryptionError::InvalidFinalMediaSize)
    ));
}

/// The reader API runs on the stream, but a writer's failure still reaches its
/// caller as the writer's own `io::Error`, which the client's download tells
/// from a media failure by its type.
#[test]
fn reader_api_keeps_a_writers_failure_its_own() {
    struct Refuses;
    impl std::io::Write for Refuses {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the sink refused"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let encrypted = encrypt_media(&plaintext(20_000), MediaType::Image).expect("encrypts");
    let error = DownloadUtils::decrypt_stream_to_writer(
        Cursor::new(&encrypted.data_to_upload),
        &encrypted.media_key,
        MediaType::Image,
        &mut Refuses,
    )
    .expect_err("the writer refuses");
    let io = error
        .downcast_ref::<std::io::Error>()
        .expect("the error is the writer's own");
    assert_eq!(io.to_string(), "the sink refused");
    assert!(error.downcast_ref::<MediaDecryptionError>().is_none());
}
