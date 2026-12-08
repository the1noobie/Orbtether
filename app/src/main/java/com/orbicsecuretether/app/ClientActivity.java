package com.orbicsecuretether.app;

import android.app.*;
import android.content.*;
import android.graphics.*;
import android.net.*;
import android.os.*;
import android.text.*;
import android.view.*;
import android.widget.*;
import com.securetether.client.*;
import java.io.*;
import java.nio.charset.*;

public class ClientActivity extends Activity {
    private static final int VPN_REQUEST = 9001;
    private static final int EXPORT_FOLDER_REQUEST = 9002;
    private static final int DEFAULT_PORT = 4438;
    private static final String PREFS = "OrbSecureTether";
    private static final String PREF_PORT = "server_port";
    private static final String LOG_FILE_NAME = "orbic_log.txt";

    private EditText hostInput;
    private EditText portInput;
    private EditText passphraseInput;
    private TextView status;

    private String readLogSnapshot() {
        StringBuilder contents = new StringBuilder();

        try {
            BufferedReader reader = new BufferedReader(
				new InputStreamReader(openFileInput(
										  SecureTetherVpnService.LOG_FILE_NAME
									  ))
            );

            try {
                String line;
                while ((line = reader.readLine()) != null) {
                    contents.append(line).append('\n');
                }
            } finally {
                reader.close();
            }
        } catch (FileNotFoundException e) {
            return "No VPN log has been created yet. Connect or attempt a connection first.\n";
        } catch (Exception e) {
            return "Could not read VPN log: " + e.toString() + "\n";
        }

        if (contents.length() == 0) {
            return "VPN log is empty.\n";
        }

        return contents.toString();
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().setStatusBarColor(Color.rgb(15, 25, 40));
        getWindow().setNavigationBarColor(Color.rgb(15, 25, 40));

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(dp(24), dp(24), dp(24), dp(20));
        layout.setBackgroundColor(Color.rgb(15, 25, 40));

        TextView title = new TextView(this);
        title.setText("CLIENT MODE");
        title.setTextSize(25);
        title.setTextColor(Color.WHITE);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(null, 1);
        layout.addView(title);

        hostInput = new EditText(this);
        hostInput.setSingleLine(true);
        hostInput.setText("192.168.1.1");
        hostInput.setHint("Orbic server IP");
        hostInput.setTextColor(Color.WHITE);
        hostInput.setHintTextColor(Color.LTGRAY);
        layout.addView(hostInput);

        portInput = new EditText(this);
        portInput.setSingleLine(true);
        portInput.setInputType(InputType.TYPE_CLASS_NUMBER);
        portInput.setText(String.valueOf(loadSavedPort()));
        portInput.setHint("VPN server port");
        portInput.setTextColor(Color.WHITE);
        portInput.setHintTextColor(Color.LTGRAY);
        layout.addView(portInput);

        passphraseInput = new EditText(this);
        passphraseInput.setSingleLine(true);
        passphraseInput.setHint("VPN passphrase");
        passphraseInput.setTextColor(Color.WHITE);
        passphraseInput.setHintTextColor(Color.LTGRAY);
        passphraseInput.setInputType(
			InputType.TYPE_CLASS_TEXT
			| InputType.TYPE_TEXT_VARIATION_PASSWORD
        );
        layout.addView(passphraseInput);

        Button connect = new Button(this);
        connect.setText("CONNECT");
        layout.addView(connect);

        Button disconnect = new Button(this);
        disconnect.setText("DISCONNECT");
        layout.addView(disconnect);

        Button exportLog = new Button(this);
        exportLog.setText("EXPORT LOG");
        layout.addView(exportLog);

        status = new TextView(this);
        status.setTextColor(Color.LTGRAY);
        status.setText("Disconnected");
        status.setGravity(Gravity.CENTER);
        layout.addView(status);

        setContentView(layout);

        connect.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					requestVpnPermissionAndConnect();
				}
			});

        disconnect.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					stopService(new Intent(
									ClientActivity.this,
									SecureTetherVpnService.class
								));
					status.setText("Disconnected");
				}
			});

        exportLog.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					startFolderPicker();
				}
			});
    }

    private int loadSavedPort() {
        return getSharedPreferences(PREFS, MODE_PRIVATE)
			.getInt(PREF_PORT, DEFAULT_PORT);
    }

    private boolean validateInputs() {
        String host = hostInput.getText().toString().trim();
        String portText = portInput.getText().toString().trim();
        String passphrase = passphraseInput.getText().toString();

        if (host.length() == 0 || passphrase.length() < 20) {
            Toast.makeText(
				this,
				"Enter server IP and a passphrase of at least 20 characters.",
				Toast.LENGTH_LONG
            ).show();
            return false;
        }

        int port;
        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException e) {
            Toast.makeText(this, "Enter a valid server port.", Toast.LENGTH_LONG)
				.show();
            return false;
        }

        if (port < 1 || port > 65535) {
            Toast.makeText(
				this,
				"Port must be between 1 and 65535.",
				Toast.LENGTH_LONG
            ).show();
            return false;
        }

        getSharedPreferences(PREFS, MODE_PRIVATE)
			.edit()
			.putInt(PREF_PORT, port)
			.apply();

        return true;
    }

    private void requestVpnPermissionAndConnect() {
        if (!validateInputs()) {
            return;
        }

        Intent consent = VpnService.prepare(this);
        if (consent != null) {
            status.setText("Waiting for VPN permission...");
            startActivityForResult(consent, VPN_REQUEST);
        } else {
            connectToVpn();
        }
    }

    private void connectToVpn() {
        if (!validateInputs()) {
            return;
        }

        String host = hostInput.getText().toString().trim();
        int port = Integer.parseInt(portInput.getText().toString().trim());
        String passphrase = passphraseInput.getText().toString();

        Intent intent = new Intent(this, SecureTetherVpnService.class);
        intent.putExtra("host", host);
        intent.putExtra("port", port);
        intent.putExtra("passphrase", passphrase);

        try {
            startService(intent);
            status.setText("Connecting to " + host + ":" + port + "...");
        } catch (Exception e) {
            status.setText("Could not start VPN service");
            Toast.makeText(this, e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void startFolderPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(
			Intent.FLAG_GRANT_READ_URI_PERMISSION
			| Intent.FLAG_GRANT_WRITE_URI_PERMISSION
			| Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
        );

        try {
            startActivityForResult(intent, EXPORT_FOLDER_REQUEST);
        } catch (Exception e) {
            Toast.makeText(
				this,
				"Folder picker is unavailable on this Android version.",
				Toast.LENGTH_LONG
            ).show();
        }
    }

    private void exportLog(Uri treeUri) {
        String logContents = readLogSnapshot();

        try {
            android.content.ContentResolver resolver = getContentResolver();

            Uri documentUri;
            if (Build.VERSION.SDK_INT >= 21) {
                documentUri = android.provider.DocumentsContract.createDocument(
					resolver,
					android.provider.DocumentsContract
					.buildDocumentUriUsingTree(
						treeUri,
						android.provider.DocumentsContract
						.getTreeDocumentId(treeUri)
					),
					"text/plain",
					LOG_FILE_NAME
                );
            } else {
                throw new UnsupportedOperationException(
					"Folder export requires Android 5.0 or newer."
                );
            }

            if (documentUri == null) {
                throw new FileNotFoundException("Could not create log file");
            }

            OutputStream output = resolver.openOutputStream(documentUri);
            if (output == null) {
                throw new FileNotFoundException("Could not open log file");
            }

            try {
                output.write(logContents.getBytes(Charset.forName("UTF-8")));
                output.flush();
            } finally {
                output.close();
            }

            Toast.makeText(
				this,
				"Log exported as " + LOG_FILE_NAME,
				Toast.LENGTH_LONG
            ).show();

        } catch (Exception e) {
            Toast.makeText(
				this,
				"Could not export log: " + e.getMessage(),
				Toast.LENGTH_LONG
            ).show();
        }
    }

    @Override
    protected void onActivityResult(
		int requestCode,
		int resultCode,
		Intent data
    ) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == VPN_REQUEST) {
            if (resultCode == RESULT_OK) {
                connectToVpn();
            } else {
                status.setText("VPN permission denied");
            }
            return;
        }

        if (requestCode == EXPORT_FOLDER_REQUEST) {
            if (resultCode == RESULT_OK && data != null) {
                Uri treeUri = data.getData();
                if (treeUri == null) {
                    Toast.makeText(
						this,
						"No folder was selected.",
						Toast.LENGTH_LONG
                    ).show();
                    return;
                }

                int takeFlags = data.getFlags()
					& (Intent.FLAG_GRANT_READ_URI_PERMISSION
					| Intent.FLAG_GRANT_WRITE_URI_PERMISSION);

                try {
                    getContentResolver().takePersistableUriPermission(
						treeUri,
						takeFlags
                    );
                } catch (Exception ignored) {
                    // The folder remains usable for this export even if
                    // the provider does not support persistent permissions.
                }

                exportLog(treeUri);
            }
        }
    }
}
