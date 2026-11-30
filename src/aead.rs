use rustls::crypto::cipher::{
    AeadKey, InboundOpaque, Iv, Nonce, OutboundPlain, Record, RecordDecrypter, RecordEncrypter,
    Tls13AeadAlgorithm, UnsupportedOperationError, encode_record_header, make_tls13_aad,
};
use rustls::enums::ContentType;
use rustls::{ConnectionTrafficSecrets, Error};

const KEY_LEN: usize = 16;
const NONCE_LEN: usize = 16;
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
                fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordEncrypter> {
                    Box::new(Tls13AegisCipher::new(&key, iv))
                }

                fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn RecordDecrypter> {
                    Box::new(Tls13AegisCipher::new(&key, iv))
                }

                fn key_len(&self) -> usize {
                    KEY_LEN
                }

                fn iv_len(&self) -> usize {
                    NONCE_LEN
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
                    let mut aegis_key = [0u8; KEY_LEN];
                    aegis_key.copy_from_slice(key.as_ref());
                    Self {
                        key: Key::from(aegis_key),
                        iv,
                    }
                }

                #[inline(always)]
                fn instantiate(&self, seq: u64) -> Result<$aegis_cipher, Error> {
                    let nonce = Nonce::new(&self.iv, seq).to_array::<NONCE_LEN>()?;
                    Ok(<$aegis_cipher>::new(&self.key, &nonce))
                }
            }

            impl RecordEncrypter for Tls13AegisCipher {
                fn encrypt(
                    &mut self,
                    msg: Record<OutboundPlain<'_>>,
                    seq: u64,
                    out: &mut Vec<u8>,
                ) -> Result<(), Error> {
                    let total_len = self.encrypted_payload_len(msg.payload.len());
                    let typ = ContentType::ApplicationData;
                    let cipher = self.instantiate(seq)?;

                    let header = encode_record_header(typ, msg.version, total_len as u16);
                    out.reserve(header.len() + total_len);
                    out.extend_from_slice(&header);
                    let start = out.len();

                    msg.payload.copy_to_vec(out);
                    out.extend_from_slice(&msg.typ.to_array());

                    let aad = make_tls13_aad(typ, msg.version.encode(), total_len);
                    let tag = cipher.encrypt_in_place(&mut out[start..], &aad);
                    out.extend_from_slice(&tag);

                    Ok(())
                }

                fn encrypted_payload_len(&self, payload_len: usize) -> usize {
                    payload_len + 1 + TAG_LEN
                }
            }

            impl RecordDecrypter for Tls13AegisCipher {
                fn decrypt<'a>(
                    &mut self,
                    mut record: Record<InboundOpaque<'a>>,
                    seq: u64,
                ) -> Result<Record<&'a [u8]>, Error> {
                    let total_len = record.payload.len();
                    if total_len < TAG_LEN + 1 {
                        return Err(Error::DecryptError);
                    }
                    let payload_len = total_len - TAG_LEN;
                    let cipher = self.instantiate(seq)?;
                    let aad = make_tls13_aad(record.typ, record.version.version(), total_len);

                    let (ciphertext, tag) = record.payload.split_at_mut(payload_len);
                    let tag = Tag::try_from(tag).map_err(|_| Error::DecryptError)?;
                    cipher
                        .decrypt_in_place(ciphertext, &tag, &aad)
                        .map_err(|_| Error::DecryptError)?;

                    record.payload.truncate(payload_len);
                    record.into_tls13_unpadded_record()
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
