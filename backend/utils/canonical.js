import crypto from 'node:crypto';

// Length-prefixed canonical encoding: each field is "<utf8ByteLength>:<field>",
// concatenated, so adjacent fields can never be confused (["a\nb"] vs ["a","b"]).
export function canon(...fields) {
  let out = '';
  for (const field of fields) {
    out += Buffer.byteLength(field, 'utf8') + ':' + field;
  }
  return out;
}

export function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

// A base64 value is canonical when re-encoding its decoded bytes yields the
// same string; this rejects unpadded and non-normalized encodings.
export function canonicalB64(value) {
  if (Buffer.from(value, 'base64').toString('base64') !== value) {
    throw new Error('non-canonical base64');
  }
  return value;
}
