package paseto.crypto;

import java.io.ByteArrayOutputStream;

/**
 * PASETO Pre-Authentication Encoding (PAE).
 *
 * <p>PAE is defined by the PASETO specification and is used to unambiguously
 * bind together the pieces of authenticated data (header, message, footer and
 * implicit assertion) before a MAC or signature is computed over them. This
 * prevents canonicalization / concatenation-confusion attacks.</p>
 *
 * <pre>
 *   PAE(pieces):
 *     out = LE64(count(pieces))
 *     for piece in pieces:
 *       out ||= LE64(len(piece)) || piece
 * </pre>
 *
 * <p>LE64 encodes a 64-bit unsigned integer little-endian with the most
 * significant bit forced to 0 (per spec, to remain safe on platforms that
 * treat the value as signed).</p>
 */
public final class Pae {

    private Pae() {
    }

    /** Encode a 64-bit length as little-endian with the top bit cleared. */
    static byte[] le64(long n) {
        byte[] out = new byte[8];
        for (int i = 0; i < 8; i++) {
            if (i == 7) {
                n &= 0x7FL; // clear the most-significant bit of the last byte
            }
            out[i] = (byte) (n & 0xFF);
            n >>>= 8;
        }
        return out;
    }

    /** Pre-Authentication Encoding of an arbitrary number of byte-string pieces. */
    public static byte[] encode(byte[]... pieces) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeAll(out, le64(pieces.length));
        for (byte[] piece : pieces) {
            byte[] p = (piece == null) ? new byte[0] : piece;
            writeAll(out, le64(p.length));
            writeAll(out, p);
        }
        return out.toByteArray();
    }

    private static void writeAll(ByteArrayOutputStream out, byte[] data) {
        out.write(data, 0, data.length);
    }
}
