package com.orbicsecuretether.app;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.graphics.Color;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.securetether.client.SecureTetherVpnService;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class DiagnosticsActivity extends Activity {
    private EditText hostInput;
    private EditText passphraseInput;
    private TextView logView;
    private String hostLog = "Orbic log has not been retrieved yet.\n";

    private int dp(int n) {
        return (int)(n * getResources().getDisplayMetrics().density + 0.5f);
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(Color.rgb(15,25,40));
        getWindow().setNavigationBarColor(Color.rgb(15,25,40));

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16),dp(16),dp(16),dp(16));
        root.setBackgroundColor(Color.rgb(15,25,40));

        TextView title = new TextView(this);
        title.setText("DEVICE DIAGNOSTICS");
        title.setTextColor(Color.WHITE);
        title.setTextSize(23);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(null,1);
        root.addView(title);

        hostInput = new EditText(this);
        hostInput.setSingleLine(true);
        hostInput.setText("192.168.1.1");
        hostInput.setHint("Orbic IP address");
        hostInput.setTextColor(Color.WHITE);
        hostInput.setHintTextColor(Color.LTGRAY);
        root.addView(hostInput);

        passphraseInput = new EditText(this);
        passphraseInput.setSingleLine(true);
        passphraseInput.setHint("VPN passphrase (used only to authenticate log retrieval)");
        passphraseInput.setTextColor(Color.WHITE);
        passphraseInput.setHintTextColor(Color.LTGRAY);
        passphraseInput.setInputType(129);
        root.addView(passphraseInput);

        Button refresh = new Button(this);
        refresh.setText("REFRESH ANDROID LOGS");
        root.addView(refresh);
        refresh.setOnClickListener(v -> showLogs());

        Button captureLogcat = new Button(this);
        captureLogcat.setText("CAPTURE ANDROID SYSTEM LOGCAT (ROOT)");
        root.addView(captureLogcat);
        captureLogcat.setOnClickListener(v -> captureRootLogcat());

        Button fetch = new Button(this);
        fetch.setText("FETCH ORBIC HOST LOGS");
        root.addView(fetch);
        fetch.setOnClickListener(v -> fetchHostLogs());

        Button copy = new Button(this);
        copy.setText("COPY ALL DEVICE LOGS");
        root.addView(copy);
        copy.setOnClickListener(v -> copyAllLogs());

        Button copyAndroid = new Button(this);
        copyAndroid.setText("COPY ANDROID LOGS ONLY");
        root.addView(copyAndroid);
        copyAndroid.setOnClickListener(v -> copyText(readAndroidLogs()));

        Button copyHost = new Button(this);
        copyHost.setText("COPY ORBIC LOGS ONLY");
        root.addView(copyHost);
        copyHost.setOnClickListener(v -> copyText(hostLog));

        logView = new TextView(this);
        logView.setTextColor(Color.rgb(44,255,0));
        logView.setTextSize(12);
        logView.setTextIsSelectable(true);
        logView.setPadding(dp(10),dp(10),dp(10),dp(10));

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.addView(logView);
        LinearLayout.LayoutParams sp = new LinearLayout.LayoutParams(-1,0,1);
        sp.topMargin = dp(10);
        root.addView(scroll,sp);

        setContentView(root);
        hostLog = readSavedHostLog();
        showLogs();
    }

    private String readSavedHostLog() {
        try {
            FileInputStream in = openFileInput("orbic_host_log.txt");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) > 0) out.write(buffer, 0, n);
            in.close();
            return out.toString("UTF-8");
        } catch (Exception e) {
            return "Orbic log has not been retrieved yet.\n";
        }
    }

    private String readAndroidLogs() {
        StringBuilder out = new StringBuilder("===== ANDROID / APK LOG =====\n");
        try {
            FileInputStream in = openFileInput(SecureTetherVpnService.LOG_FILE_NAME);
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) > 0)
                out.append(new String(buffer,0,n,Charset.forName("UTF-8")));
            in.close();
        } catch (Exception e) {
            out.append("Unable to read Android log: ").append(e).append('\n');
        }
        out.append("\n===== ANDROID SYSTEM LOGCAT (ROOT SNAPSHOT) =====\n");
        out.append(readSavedLogcat());
        return out.toString();
    }

    private String readSavedLogcat() {
        try {
            FileInputStream in = openFileInput("android_logcat.txt");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) > 0) out.write(buffer, 0, n);
            in.close();
            return out.toString("UTF-8");
        } catch (Exception e) {
            return "No root logcat snapshot captured yet.\n";
        }
    }

    private void captureRootLogcat() {
        Toast.makeText(this,"Requesting root and capturing recent Android system logs...",Toast.LENGTH_LONG).show();
        final String secret = passphraseInput.getText().toString();
        new Thread(() -> {
            String result;
            try {
                Process process = Runtime.getRuntime().exec(
                        new String[]{"su","-c","logcat -d -v threadtime -t 4000"});
                ByteArrayOutputStream bytes = new ByteArrayOutputStream();
                InputStream in = process.getInputStream();
                byte[] buffer = new byte[4096];
                int n;
                while ((n = in.read(buffer)) > 0) bytes.write(buffer,0,n);
                in.close();
                int exit = process.waitFor();
                result = bytes.toString("UTF-8");
                if (result.length() > 2 * 1024 * 1024)
                    result = result.substring(result.length() - 2 * 1024 * 1024);
                if (secret.length() >= 20) result = result.replace(secret,"[REDACTED]");
                if (exit != 0) result = "ROOT LOGCAT FAILED (exit " + exit + ")\n" + result;
                java.io.FileOutputStream file = openFileOutput("android_logcat.txt", MODE_PRIVATE);
                file.write(result.getBytes(Charset.forName("UTF-8")));
                file.close();
            } catch (Exception e) {
                result = "ROOT LOGCAT FAILED: " + e + "\n";
            }
            final String snapshot = result;
            runOnUiThread(() -> {
                showLogs();
                Toast.makeText(this,
                        snapshot.startsWith("ROOT LOGCAT FAILED")
                                ? "Root logcat capture failed"
                                : "Android system logcat captured",
                        Toast.LENGTH_LONG).show();
            });
        },"OrbSecureTether-Logcat").start();
    }

    private void showLogs() {
        logView.setText(readAndroidLogs()
                + "\n===== ORBIC HOST LOG (last retrieval) =====\n"
                + hostLog);
    }

    private void fetchHostLogs() {
        final String host = hostInput.getText().toString().trim();
        final String pass = passphraseInput.getText().toString();
        if (host.length() == 0 || pass.length() < 20) {
            Toast.makeText(this,"Enter the Orbic IP and the configured passphrase.",Toast.LENGTH_LONG).show();
            return;
        }
        Toast.makeText(this,"Retrieving authenticated Orbic logs...",Toast.LENGTH_SHORT).show();
        fetchHostLogsAsync(host,pass);
    }

    private void fetchHostLogsAsync(final String host, final String pass) {
        new Thread(() -> {
            String result;
            try {
                result = retrieveHostLog(host,pass);
            } catch (Exception e) {
                result = "HOST LOG RETRIEVAL FAILED: " + e + "\n"
                        + "Android logs remain available locally.\n";
            }
            final String finalResult = result;
            if (!finalResult.startsWith("HOST LOG RETRIEVAL FAILED")) {
                try {
                    java.io.FileOutputStream saved = openFileOutput("orbic_host_log.txt", MODE_PRIVATE);
                    saved.write(finalResult.getBytes(Charset.forName("UTF-8")));
                    saved.close();
                } catch (Exception ignored) {}
            }
            runOnUiThread(() -> {
                hostLog = finalResult;
                showLogs();
                Toast.makeText(this,
                        finalResult.startsWith("HOST LOG RETRIEVAL FAILED")
                                ? "Could not retrieve Orbic logs"
                                : "Orbic logs retrieved",
                        Toast.LENGTH_LONG).show();
            });
        },"OrbSecureTether-Diagnostics").start();
    }

    private String retrieveHostLog(String host, String pass) throws Exception {
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(host,4440),5000);
        socket.setSoTimeout(8000);
        try {
            OutputStream out = socket.getOutputStream();
            InputStream in = socket.getInputStream();

            out.write(new byte[]{'O','S','T','L','O','G','1','\n'});
            out.flush();

            byte[] nonce = readExact(in,32);
            byte[] key = MessageDigest.getInstance("SHA-256")
                    .digest(pass.getBytes(Charset.forName("UTF-8")));
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key,"HmacSHA256"));
            byte[] proof = mac.doFinal(nonce);
            out.write(proof);
            out.flush();

            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) != -1) {
                if (data.size() + n > 1024 * 1024)
                    throw new IllegalStateException("Host log exceeds 1 MiB limit");
                data.write(buffer,0,n);
            }
            return "===== ORBIC HOST LOG (retrieved) =====\n"
                    + data.toString("UTF-8");
        } finally {
            try { socket.close(); } catch (Exception ignored) {}
        }
    }

    private byte[] readExact(InputStream in,int length) throws Exception {
        byte[] result = new byte[length];
        int done = 0;
        while (done < length) {
            int n = in.read(result,done,length-done);
            if (n < 0) throw new java.io.EOFException("Host closed during authentication");
            done += n;
        }
        return result;
    }

    private void copyAllLogs() {
        copyText(readAndroidLogs()
                + "\n===== ORBIC HOST LOG =====\n"
                + hostLog);
    }

    private void copyText(String value) {
        ClipboardManager clipboard =
                (ClipboardManager)getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("OrbSecureTether diagnostics",value));
            Toast.makeText(this,"Logs copied to clipboard",Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this,"Clipboard unavailable",Toast.LENGTH_LONG).show();
        }
    }
}
