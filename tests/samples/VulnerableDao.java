// INTENTIONALLY VULNERABLE demo file used by CodeGuard tests. Do NOT use this code.
import java.io.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.crypto.Cipher;

public class VulnerableDao {
    private static final String password = "Adm1nPass2024";

    public ResultSet findUser(Connection conn, String name) throws Exception {
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public void runBackup(String dir) throws Exception {
        Runtime.getRuntime().exec("tar -czf backup.tgz " + dir);
    }

    public Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }

    public byte[] hash(String data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        return md.digest(data.getBytes());
    }
}
