/*
 * The canonical record and its digest, in Java (docs/records.md, /spec#records). Apache-2.0, like the rest of recorders/.
 *
 * RFC 8785 under the RiskRouter profile, byte for byte the same as tools/records.mjs, the Python verifier and the Python
 * and Node recorders, held to spec-vectors.json by tests/canonical-langs.test.mjs:
 *
 *   - a record is a JSON object; keys match ^[a-z][a-z0-9_]{0,63}$ and are written in byte order;
 *   - numbers are whole and within +/-(2^53 - 1) ("1.0" is the number 1, as in JavaScript; a fraction is refused);
 *   - strings are valid Unicode (a lone surrogate is refused) and escaped exactly as ECMAScript's JSON.stringify does;
 *   - at most 32 deep;
 *   - record_digest = SHA-256(salt || UTF-8(canonical)), the salt 16 to 64 bytes of lowercase hex.
 *
 * It reads JSON itself, because a parser that quietly repairs a lone surrogate or rounds a number would give another
 * digest. The record and its salt stay with you: send only the digest and the kind (POST /api/v2/evidence), after the
 * record is in your own journal. No dependencies; Java 11 or later.
 *
 *   java CanonicalRecord.java canonical record.json
 *   java CanonicalRecord.java digest <salt_hex> record.json
 *   java CanonicalRecord.java lines        (stdin: "<salt_hex> <record JSON>" per line; for the cross-language test)
 */
package eu.riskrouter.record;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;

public final class CanonicalRecord {
  public static final int MAX_DEPTH = 32;
  private static final Pattern KEY = Pattern.compile("^[a-z][a-z0-9_]{0,63}$");
  private static final Pattern SALT = Pattern.compile("^(?:[0-9a-f]{2}){16,64}$");
  private static final BigInteger SAFE = BigInteger.valueOf(9007199254740991L);

  /** Why a value has no canonical form. */
  public static final class RecordException extends Exception {
    public RecordException(String message) { super(message); }
  }

  private CanonicalRecord() {}

  /** The canonical form of a record given as JSON text. */
  public static String canonical(String json) throws RecordException {
    Object v = new Reader(json).document();
    if (!(v instanceof Map)) throw new RecordException("a record is a JSON object");
    StringBuilder out = new StringBuilder();
    write(v, 1, "$", out);
    return out.toString();
  }

  /** SHA-256(salt || UTF-8(canonical)), lowercase hex. */
  public static String digest(String saltHex, String json) throws RecordException {
    if (saltHex == null || !SALT.matcher(saltHex).matches()) throw new RecordException("the salt is 16 to 64 bytes written as lowercase hex (32 to 128 characters)");
    byte[] canon = canonical(json).getBytes(StandardCharsets.UTF_8);
    try {
      MessageDigest sha = MessageDigest.getInstance("SHA-256");
      sha.update(hexToBytes(saltHex));
      sha.update(canon);
      return toHex(sha.digest());
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** A fresh salt: 16 random bytes as lowercase hex. */
  public static String newSalt() {
    byte[] b = new byte[16];
    new SecureRandom().nextBytes(b);
    return toHex(b);
  }

  @SuppressWarnings("unchecked")
  private static void write(Object v, int depth, String where, StringBuilder out) throws RecordException {
    if (depth > MAX_DEPTH) throw new RecordException(where + ": nested more than " + MAX_DEPTH + " deep");
    if (v == null) { out.append("null"); return; }
    if (v instanceof Boolean) { out.append(((Boolean) v) ? "true" : "false"); return; }
    if (v instanceof BigInteger) { out.append(v.toString()); return; }
    if (v instanceof String) { string((String) v, where, out); return; }
    if (v instanceof List) {
      List<Object> list = (List<Object>) v;
      out.append('[');
      for (int i = 0; i < list.size(); i++) {
        if (i > 0) out.append(',');
        write(list.get(i), depth + 1, where + "[" + i + "]", out);
      }
      out.append(']');
      return;
    }
    if (v instanceof Map) {
      Map<String, Object> map = (Map<String, Object>) v;
      for (String k : map.keySet()) {
        if (!KEY.matcher(k).matches()) throw new RecordException(where + ": key \"" + k + "\" is not lower-case a-z, 0-9 and _ starting with a letter");
      }
      // The key alphabet is ASCII, so String order is byte order.
      TreeMap<String, Object> sorted = new TreeMap<>(map);
      out.append('{');
      boolean first = true;
      for (Map.Entry<String, Object> e : sorted.entrySet()) {
        if (!first) out.append(',');
        first = false;
        string(e.getKey(), where, out);
        out.append(':');
        write(e.getValue(), depth + 1, where + "." + e.getKey(), out);
      }
      out.append('}');
      return;
    }
    throw new RecordException(where + ": not a JSON value a record may hold");
  }

  /** As ECMAScript's JSON.stringify writes a string (RFC 8785 section 3.2.2.2). */
  private static void string(String s, String where, StringBuilder out) throws RecordException {
    out.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (Character.isHighSurrogate(c)) {
        if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) throw new RecordException(where + ": the string is not valid Unicode (a lone surrogate)");
        out.append(c).append(s.charAt(++i));
        continue;
      }
      if (Character.isLowSurrogate(c)) throw new RecordException(where + ": the string is not valid Unicode (a lone surrogate)");
      switch (c) {
        case '"': out.append("\\\""); break;
        case '\\': out.append("\\\\"); break;
        case '\b': out.append("\\b"); break;
        case '\f': out.append("\\f"); break;
        case '\n': out.append("\\n"); break;
        case '\r': out.append("\\r"); break;
        case '\t': out.append("\\t"); break;
        default:
          if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
          else out.append(c);
      }
    }
    out.append('"');
  }

  /** A strict JSON reader: whole documents, numbers kept exact, \\u escapes kept as written (lone surrogates included). */
  private static final class Reader {
    private final String s;
    private int i = 0;

    Reader(String s) { this.s = s; }

    Object document() throws RecordException {
      Object v = value(0);
      space();
      if (i != s.length()) throw new RecordException("not JSON: text after the value");
      return v;
    }

    private void space() { while (i < s.length() && (s.charAt(i) == ' ' || s.charAt(i) == '\t' || s.charAt(i) == '\n' || s.charAt(i) == '\r')) i++; }

    private RecordException bad(String what) { return new RecordException("not JSON: " + what + " at offset " + i); }

    private Object value(int depth) throws RecordException {
      if (depth > 512) throw bad("nesting too deep");
      space();
      if (i >= s.length()) throw bad("the text ends early");
      char c = s.charAt(i);
      if (c == '{') {
        i++;
        Map<String, Object> m = new LinkedHashMap<>();
        space();
        if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
        while (true) {
          space();
          if (i >= s.length() || s.charAt(i) != '"') throw bad("a key");
          String k = str();
          space();
          if (i >= s.length() || s.charAt(i) != ':') throw bad("a colon");
          i++;
          m.remove(k);
          m.put(k, value(depth + 1));   // a repeated key: the last wins, as in JavaScript and Python
          space();
          if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
          if (i < s.length() && s.charAt(i) == '}') { i++; return m; }
          throw bad("a comma or a closing brace");
        }
      }
      if (c == '[') {
        i++;
        List<Object> a = new ArrayList<>();
        space();
        if (i < s.length() && s.charAt(i) == ']') { i++; return a; }
        while (true) {
          a.add(value(depth + 1));
          space();
          if (i < s.length() && s.charAt(i) == ',') { i++; continue; }
          if (i < s.length() && s.charAt(i) == ']') { i++; return a; }
          throw bad("a comma or a closing bracket");
        }
      }
      if (c == '"') return str();
      if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
      if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
      if (s.startsWith("null", i)) { i += 4; return null; }
      return number();
    }

    private String str() throws RecordException {
      i++;
      StringBuilder b = new StringBuilder();
      while (true) {
        if (i >= s.length()) throw bad("an unterminated string");
        char c = s.charAt(i++);
        if (c == '"') return b.toString();
        if (c < 0x20) throw bad("a control character in a string");
        if (c != '\\') { b.append(c); continue; }
        if (i >= s.length()) throw bad("an unterminated escape");
        char e = s.charAt(i++);
        switch (e) {
          case '"': b.append('"'); break;
          case '\\': b.append('\\'); break;
          case '/': b.append('/'); break;
          case 'b': b.append('\b'); break;
          case 'f': b.append('\f'); break;
          case 'n': b.append('\n'); break;
          case 'r': b.append('\r'); break;
          case 't': b.append('\t'); break;
          case 'u':
            if (i + 4 > s.length()) throw bad("a short \\u escape");
            try { b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); } catch (NumberFormatException x) { throw bad("a \\u escape"); }
            i += 4;
            break;
          default: throw bad("an unknown escape");
        }
      }
    }

    /** A number, as JavaScript reads it: an integral value within +/-(2^53 - 1) is kept; anything else is refused. */
    private Object number() throws RecordException {
      int start = i;
      if (i < s.length() && s.charAt(i) == '-') i++;
      if (i >= s.length() || !Character.isDigit(s.charAt(i))) throw bad("a value");
      if (s.charAt(i) == '0') i++; else while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
      boolean integral = true;
      if (i < s.length() && s.charAt(i) == '.') {
        integral = false; i++;
        if (i >= s.length() || !Character.isDigit(s.charAt(i))) throw bad("a fraction");
        while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
      }
      if (i < s.length() && (s.charAt(i) == 'e' || s.charAt(i) == 'E')) {
        integral = false; i++;
        if (i < s.length() && (s.charAt(i) == '+' || s.charAt(i) == '-')) i++;
        if (i >= s.length() || !Character.isDigit(s.charAt(i))) throw bad("an exponent");
        while (i < s.length() && Character.isDigit(s.charAt(i))) i++;
      }
      String t = s.substring(start, i);
      BigInteger n;
      if (integral) n = new BigInteger(t);
      else {
        // As a double, the way JavaScript and Python read it, then kept only if whole.
        double d = Double.parseDouble(t);
        if (Double.isNaN(d) || Double.isInfinite(d) || d != Math.rint(d)) throw new RecordException("numbers must be whole and within +/-(2^53 - 1); write money as integer cents");
        n = new BigDecimal(d).toBigIntegerExact();
      }
      if (n.abs().compareTo(SAFE) > 0) throw new RecordException("numbers must be whole and within +/-(2^53 - 1); write money as integer cents");
      return n;
    }
  }

  static byte[] hexToBytes(String h) {
    byte[] b = new byte[h.length() / 2];
    for (int k = 0; k < b.length; k++) b[k] = (byte) Integer.parseInt(h.substring(2 * k, 2 * k + 2), 16);
    return b;
  }

  static String toHex(byte[] b) {
    StringBuilder out = new StringBuilder(b.length * 2);
    for (byte x : b) out.append(String.format("%02x", x & 0xff));
    return out.toString();
  }

  public static void main(String[] args) throws Exception {
    if (args.length == 2 && args[0].equals("canonical")) {
      System.out.println(canonical(Files.readString(Path.of(args[1]), StandardCharsets.UTF_8)));
    } else if (args.length == 3 && args[0].equals("digest")) {
      System.out.println(digest(args[1], Files.readString(Path.of(args[2]), StandardCharsets.UTF_8)));
    } else if (args.length == 1 && args[0].equals("lines")) {
      BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
      java.io.PrintStream out = new java.io.PrintStream(System.out, true, StandardCharsets.UTF_8);
      for (String line; (line = in.readLine()) != null; ) {
        int sp = line.indexOf(' ');
        try {
          String json = line.substring(sp + 1);
          out.println("ok " + digest(line.substring(0, sp), json) + " " + toHex(canonical(json).getBytes(StandardCharsets.UTF_8)));
        } catch (RecordException e) {
          out.println("refused " + e.getMessage());
        }
      }
    } else {
      System.err.println("usage: java CanonicalRecord.java canonical <record.json> | digest <salt_hex> <record.json> | lines");
      System.exit(2);
    }
  }
}
