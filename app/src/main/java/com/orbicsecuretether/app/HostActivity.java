package com.orbicsecuretether.app;

import android.app.*;
import android.os.*;
import android.graphics.Color;
import android.view.*;
import android.widget.*;
import java.net.*;
import java.io.*;

public class HostActivity extends Activity {

    EditText addressInput;
    EditText portInput;
    TextView statusText;
    Button testButton;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().setStatusBarColor(Color.rgb(15,25,40));
        getWindow().setNavigationBarColor(Color.rgb(15,25,40));

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(25,25,25,25);
        layout.setBackgroundColor(Color.rgb(15,25,40));

        ScrollView scroll = new ScrollView(this);
        scroll.addView(layout);
        setContentView(scroll);

        TextView title = new TextView(this);
        title.setText("HOST MODE");
        title.setTextSize(26);
        title.setTextColor(Color.WHITE);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(null,1);
        layout.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("Orbic RC400L Server Control");
        subtitle.setTextColor(Color.LTGRAY);
        subtitle.setTextSize(15);
        subtitle.setGravity(Gravity.CENTER);

        addSpace(layout,20);
        layout.addView(subtitle);

        addSpace(layout,30);
        addLabel(layout,"ORBIC IP ADDRESS");

        addressInput = new EditText(this);
        addressInput.setSingleLine(true);
        addressInput.setText("192.168.1.1");
        addressInput.setTextColor(Color.WHITE);
        addressInput.setHint("Server IP address");
        layout.addView(addressInput);

        addSpace(layout,15);
        addLabel(layout,"SERVER PORT");

        portInput = new EditText(this);
        portInput.setSingleLine(true);
        portInput.setInputType(2);
        portInput.setText("4433");
        portInput.setTextColor(Color.WHITE);
        layout.addView(portInput);

        addSpace(layout,25);

        Button saveButton = new Button(this);
        saveButton.setText("SAVE CONFIGURATION");
        layout.addView(saveButton);

        saveButton.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					saveConfiguration();
				}
			});

        addSpace(layout,20);

        statusText = new TextView(this);
        statusText.setText("Server Status: Not tested");
        statusText.setTextColor(Color.rgb(255,180,90));
        statusText.setTextSize(16);
        statusText.setGravity(Gravity.CENTER);
        layout.addView(statusText);

        addSpace(layout,25);

        testButton = new Button(this);
        testButton.setText("TEST SERVER CONNECTION");
        layout.addView(testButton);

        testButton.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					testConnection();
				}
			});

        addSpace(layout,15);

        Button backButton = new Button(this);
        backButton.setText("BACK");
        layout.addView(backButton);

        backButton.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					finish();
				}
			});

        loadConfiguration();
    }

    private void addLabel(LinearLayout layout, String text) {
        TextView label = new TextView(this);
        label.setText(text);
        label.setTextColor(Color.LTGRAY);
        label.setTextSize(14);
        layout.addView(label);
    }

    private void addSpace(LinearLayout layout, int height) {
        View space = new View(this);
        layout.addView(space,
					   new LinearLayout.LayoutParams(-1,height));
    }

    private void saveConfiguration() {

        String address = addressInput.getText().toString().trim();
        String port = portInput.getText().toString().trim();

        if (address.length() == 0 || port.length() == 0) {
            Toast.makeText(this,"Enter IP and port.",
						   Toast.LENGTH_SHORT).show();
            return;
        }

        int portNumber;

        try {
            portNumber = Integer.parseInt(port);
        } catch (NumberFormatException e) {
            Toast.makeText(this,"Invalid port.",
						   Toast.LENGTH_SHORT).show();
            return;
        }

        if (portNumber < 1 || portNumber > 65535) {
            Toast.makeText(this,"Port must be between 1 and 65535.",
						   Toast.LENGTH_SHORT).show();
            return;
        }

        getSharedPreferences("OrbSecureTether",MODE_PRIVATE)
            .edit()
            .putString("server_ip",address)
            .putInt("server_port",portNumber)
            .apply();

        Toast.makeText(this,"Configuration saved.",
					   Toast.LENGTH_SHORT).show();
    }

    private void loadConfiguration() {

        android.content.SharedPreferences prefs =
            getSharedPreferences("OrbSecureTether",MODE_PRIVATE);

        addressInput.setText(
            prefs.getString("server_ip","192.168.1.1"));

        portInput.setText(
            String.valueOf(prefs.getInt("server_port",4438)));
    }

    private void testConnection() {

        final String address =
            addressInput.getText().toString().trim();

        final String portText =
            portInput.getText().toString().trim();

        if (address.length() == 0 || portText.length() == 0) {
            Toast.makeText(this,"Enter IP and port.",
						   Toast.LENGTH_SHORT).show();
            return;
        }

        final int port;

        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException e) {
            Toast.makeText(this,"Invalid port.",
						   Toast.LENGTH_SHORT).show();
            return;
        }

        if (port < 1 || port > 65535) {
            Toast.makeText(this,"Invalid port.",
						   Toast.LENGTH_SHORT).show();
            return;
        }

        saveConfiguration();

        testButton.setEnabled(false);
        testButton.setText("TESTING...");

        statusText.setText("Server Status: Testing...");
        statusText.setTextColor(Color.YELLOW);

        new Thread(new Runnable() {
				@Override
				public void run() {

					String result;
					int resultColor;

					try {
						Socket socket = new Socket();

						socket.connect(
							new InetSocketAddress(address,port),4000);

						socket.close();

						result = "TCP PORT OPEN";
						resultColor = Color.GREEN;

					} catch (ConnectException e) {

						result = "CONNECTION REFUSED";
						resultColor = Color.RED;

					} catch (SocketTimeoutException e) {

						result = "CONNECTION TIMED OUT";
						resultColor = Color.RED;

					} catch (UnknownHostException e) {

						result = "UNKNOWN SERVER ADDRESS";
						resultColor = Color.RED;

					} catch (Exception e) {

						result = "ERROR: " + e.getMessage();
						resultColor = Color.RED;
					}

					final String finalResult = result;
					final int finalColor = resultColor;

					runOnUiThread(new Runnable() {
							@Override
							public void run() {

								statusText.setText(
									"Server Status: " + finalResult);

								statusText.setTextColor(finalColor);

								testButton.setEnabled(true);
								testButton.setText(
									"TEST SERVER CONNECTION");
							}
						});
				}
			}).start();
    }
}
