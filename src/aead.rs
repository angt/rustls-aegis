use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter, MessageEncrypter,
    Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload, Tls13AeadAlgorithm,
    UnsupportedOperationError, make_tls13_aad,
};
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion};

const KEY_LEN: usize = 16;
const IV_LEN: usize = 16;
const TAG_LEN: usize = 16;

macro_rules! aegis_mod {
    (
        $internal_mod_name:ident,
        $public_name:ident,
        $aegis_module:path,
        $aegis_cipher:ty
    ) => {
        mod $internal_mod_name {
            use super::*;
            use $aegis_module::{Key, Tag};

            pub(crate) struct $public_name;

            impl Tls13AeadAlgorithm for $public_name {
                fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
                    Box::new(Tls13AegisCipher::new(&key, iv))
                }

                fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
                    Box::new(Tls13AegisCipher::new(&key, iv))
                }

                fn key_len(&self) -> usize {
                    KEY_LEN
                }

                // AEGIS takes a 128-bit nonce, not the 96-bit one the built-in
                // suites use. This is the whole reason 0.23 needs a patched
                // rustls: without it the traffic IV would be 12 bytes.
                fn iv_len(&self) -> usize {
                    IV_LEN
                }

                fn extract_keys(
                    &self,
                    _key: AeadKey,
                    _iv: Iv,
                ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                    Err(UnsupportedOperationError)
                }
            }

            struct Tls13AegisCipher {
                key: Key,
                iv: Iv,
            }

            impl Tls13AegisCipher {
                fn new(key: &AeadKey, iv: Iv) -> Self {
                    // rustls sizes `key` from `key_len()`, so this is `KEY_LEN`
                    // in production. Slice rather than require an exact length:
                    // 0.23 has no public way to build an `AeadKey` of a given
                    // length, which makes test-only keys 32 bytes long.
                    let key = key.as_ref();
                    debug_assert!(key.len() >= KEY_LEN);
                    let mut aegis_key = [0u8; KEY_LEN];
                    aegis_key.copy_from_slice(&key[..KEY_LEN]);
                    Self {
                        key: Key::from(aegis_key),
                        iv,
                    }
                }

                #[inline(always)]
                fn instantiate(&self, seq: u64) -> Result<$aegis_cipher, Error> {
                    let nonce = Nonce::new(&self.iv, seq).to_array::<IV_LEN>()?;
                    Ok(<$aegis_cipher>::new(&self.key, &nonce))
                }
            }

            impl MessageEncrypter for Tls13AegisCipher {
                fn encrypt(
                    &mut self,
                    msg: OutboundPlainMessage<'_>,
                    seq: u64,
                ) -> Result<OutboundOpaqueMessage, Error> {
                    let inner_len = msg.payload.len() + 1;
                    let total_len = inner_len + TAG_LEN;

                    let mut payload = PrefixedPayload::with_capacity(total_len);
                    payload.extend_from_chunks(&msg.payload);
                    payload.extend_from_slice(&[u8::from(msg.typ)]);

                    let cipher = self.instantiate(seq)?;
                    let aad = make_tls13_aad(total_len);
                    let tag = cipher.encrypt_in_place(payload.as_mut(), &aad);
                    payload.extend_from_slice(&tag);

                    Ok(OutboundOpaqueMessage::new(
                        ContentType::ApplicationData,
                        ProtocolVersion::TLSv1_2,
                        payload,
                    ))
                }

                fn encrypted_payload_len(&self, payload_len: usize) -> usize {
                    payload_len + 1 + TAG_LEN
                }
            }

            impl MessageDecrypter for Tls13AegisCipher {
                fn decrypt<'a>(
                    &mut self,
                    mut msg: InboundOpaqueMessage<'a>,
                    seq: u64,
                ) -> Result<InboundPlainMessage<'a>, Error> {
                    let buf: &mut [u8] = &mut msg.payload;
                    let total_len = buf.len();
                    if total_len < TAG_LEN + 1 {
                        return Err(Error::DecryptError);
                    }

                    let payload_len = total_len - TAG_LEN;
                    let (ciphertext, tag) = buf.split_at_mut(payload_len);
                    let tag = Tag::try_from(&*tag).map_err(|_| Error::DecryptError)?;

                    let cipher = self.instantiate(seq)?;
                    let aad = make_tls13_aad(total_len);
                    cipher
                        .decrypt_in_place(ciphertext, &tag, &aad)
                        .map_err(|_| Error::DecryptError)?;

                    msg.payload.truncate(payload_len);
                    msg.into_tls13_unpadded_message()
                }
            }
        }
        pub(crate) use $internal_mod_name::$public_name;
    };
}

aegis_mod!(
    internal_aegis128l,
    Aegis128L,
    aegis::aegis128l,
    aegis::aegis128l::Aegis128L<TAG_LEN>
);

aegis_mod!(
    internal_aegis128x2,
    Aegis128X2,
    aegis::aegis128x2,
    aegis::aegis128x2::Aegis128X2<TAG_LEN>
);

aegis_mod!(
    internal_aegis128x4,
    Aegis128X4,
    aegis::aegis128x4,
    aegis::aegis128x4::Aegis128X4<TAG_LEN>
);
