package com.orbicsecuretether.app;

import android.app.Activity;
import android.os.Bundle;
import android.graphics.Color;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.content.Intent;

public class MainActivity extends Activity {
    private int dp(int value) {
        return (int)(value * getResources().getDisplayMetrics().density + 0.5f);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        getWindow().setStatusBarColor(Color.rgb(15, 25, 40));
        getWindow().setNavigationBarColor(Color.rgb(15, 25, 40));

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setGravity(Gravity.CENTER_HORIZONTAL);
        layout.setPadding(dp(24), dp(30), dp(24), dp(20));
        layout.setBackgroundColor(Color.rgb(15, 25, 40));

        TextView title = new TextView(this);
        title.setText("ORBIC SECURE TETHER");
        title.setTextSize(25);
        title.setTextColor(Color.WHITE);
        title.setGravity(Gravity.CENTER);
        title.setTypeface(null, 1);
        layout.addView(title, new LinearLayout.LayoutParams(-1, -2));

        TextView subtitle = new TextView(this);
        subtitle.setText("Secure Network Connection");
        subtitle.setTextSize(14);
        subtitle.setTextColor(Color.LTGRAY);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subParams = new LinearLayout.LayoutParams(-1, -2);
        subParams.setMargins(0, dp(8), 0, dp(35));
        layout.addView(subtitle, subParams);

        Button hostButton = new Button(this);
        hostButton.setText("HOST MODE");
        layout.addView(hostButton, buttonParams());
        hostButton.setOnClickListener(new View.OnClickListener() {
				@Override public void onClick(View v) {
					startActivity(new Intent(MainActivity.this, HostActivity.class));
				}
			});

        Button clientButton = new Button(this);
        clientButton.setText("CLIENT MODE");
        layout.addView(clientButton, buttonParams());
        clientButton.setOnClickListener(new View.OnClickListener() {
				@Override public void onClick(View v) {
					startActivity(new Intent(MainActivity.this, ClientActivity.class));
				}
			});

        Button diagnosticsButton = new Button(this);
        diagnosticsButton.setText("DEVICE DIAGNOSTICS");
        layout.addView(diagnosticsButton, buttonParams());
        diagnosticsButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, DiagnosticsActivity.class));
            }
        });

        setContentView(layout);
    }

    private LinearLayout.LayoutParams buttonParams() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, dp(60));
        p.setMargins(0, dp(8), 0, dp(8));
        return p;
    }
}

