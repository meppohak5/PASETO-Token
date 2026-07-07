import paseto.model.PasetoToken;
import java.nio.file.*;
import java.util.*;

public class VectorVerification {
    public static void main(String[] a) throws Exception {
        List<String> lines = Files.readAllLines(Paths.get("verification/vectors/public-vectors.txt"));
        int pass=0, fail=0;
        for (String line : lines) {
            String[] f = line.split("\\|", -1);
            for (int i=0;i<f.length;i++) f[i]=f[i].replace("\\n","\n");
            String v=f[0], name=f[1], pkHex=f[2], skHex=f[3];
            String pkPem=f[4], skPem=f[5], token=f[6], payload=f[7], footer=f[8], implicit=f[9];

            PasetoToken t = PasetoToken.parse(token);
            if (!t.isValid()) { System.out.println(name+" PARSE FAIL: "+t.getParseError()); fail++; continue; }

            // pick key material by version
            String verifyKey = (v.equals("v1")) ? pkHex : (v.equals("v3")) ? pkPem : pkHex;
            String signKey   = (v.equals("v1")) ? skHex : (v.equals("v3")) ? skPem : skHex;

            boolean claimsOk = t.getClaims().equals(payload);
            boolean verified = t.verify(verifyKey, implicit);

            // Re-sign the same claims/footer/implicit and verify the fresh token
            String reToken = t.reSign(signKey, t.getClaims(), t.getFooterString(), implicit);
            PasetoToken t2 = PasetoToken.parse(reToken);
            boolean reVerified = t2.verify(verifyKey, implicit);
            // Ed25519 is deterministic -> the re-signed token must equal the original
            boolean deterministicMatch = (v.equals("v2")||v.equals("v4")) ? reToken.equals(token) : true;

            boolean ok = claimsOk && verified && reVerified && deterministicMatch;
            System.out.printf("%-5s %-6s claims=%-5s verify=%-5s reVerify=%-5s detMatch=%-5s %s%n",
                    v, name, claimsOk, verified, reVerified, deterministicMatch, ok?"OK":"*** FAIL ***");
            if (ok) pass++; else fail++;
        }
        System.out.println("\n"+pass+" passed, "+fail+" failed");
        if (fail>0) System.exit(1);
    }
}
