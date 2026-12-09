package com.securetether.client;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;

import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicBoolean;

public class SecureTetherVpnService extends VpnService {

    public static final String LOG_FILE_NAME = "orbic_vpn_log.txt";

    private static final String TAG = "SecureTether";
    private static final String CHANNEL = "securetether_vpn";
    private static final int NOTIFICATION_ID = 4438;
    private static final int DEFAULT_PORT = 4438;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final Object logLock = new Object();

    private Thread worker;
    private Socket socket;
    private ParcelFileDescriptor vpnInterface;
    private ParcelFileDescriptor socketDescriptor;
    private long connectionStartedAt;

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
        logMessage("VPN service created");
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent == null) {
            logMessage("Service received a null start intent");
            stopSelf();
            return START_NOT_STICKY;
        }

        final String host = intent.getStringExtra("host");
        final String passphrase = intent.getStringExtra("passphrase");
        final int port = intent.getIntExtra("port", DEFAULT_PORT);

        if (host == null || host.trim().length() == 0
			|| port < 1 || port > 65535
			|| passphrase == null || passphrase.length() < 20) {
            logMessage("Invalid host, port, or passphrase");
            stopSelf();
            return START_NOT_STICKY;
        }

        if (!running.compareAndSet(false, true)) {
            logMessage("A tunnel is already starting or running");
            return START_NOT_STICKY;
        }

        startForeground(
			NOTIFICATION_ID,
			buildNotification("Connecting to " + host + ":" + port)
        );

        logMessage("Starting connection to " + host + ":" + port);

        worker = new Thread(new Runnable() {
				@Override
				public void run() {
					runTunnel(host.trim(), port, passphrase);
				}
			}, "SecureTether-VPN");

        worker.start();
        return START_NOT_STICKY;
    }

    private void runTunnel(String host, int port, String passphrase) {
        try {
            connectionStartedAt = SystemClock.elapsedRealtime();
            logMessage("Connecting to " + host + ":" + port);

            socket = new Socket();
            socket.bind(null);

            boolean protectedSocket = protect(socket);
            logMessage("Socket bound: " + socket.isBound());
            logMessage("Socket protected: " + protectedSocket);

            if (!protectedSocket) {
                throw new IllegalStateException(
					"Could not protect tunnel socket"
                );
            }

            socket.connect(new InetSocketAddress(host, port), 10000);
            socket.setTcpNoDelay(true);
            socket.setKeepAlive(true);
            logMessage("Protected TCP connection established in "
                + elapsedSeconds() + " seconds");

            Builder builder = new Builder();
            builder.setSession("SecureTether");
            builder.setMtu(1400);
            builder.addAddress("10.77.0.2", 30);
            addRoutesExceptSubnet(builder, "192.168.1.0", 24);
            builder.addDnsServer("192.168.1.1");
            logMessage("VPN routes installed; bypassing Orbic LAN 192.168.1.0/24");
            logMessage("VPN DNS server set to 192.168.1.1");
            // The Orbic host currently forwards IPv4 only. Do not install
            // an IPv6 default route until end-to-end IPv6 is implemented.

            vpnInterface = builder.establish();
            if (vpnInterface == null) {
                throw new IllegalStateException(
					"Android refused VPN interface"
                );
            }

            socketDescriptor = ParcelFileDescriptor.fromSocket(socket);

            logMessage("IPv4-only VPN interface established");
            logMessage("Starting native encrypted transport; elapsed "
                + elapsedSeconds() + " seconds");

            int result = NativeTunnel.run(
				vpnInterface.getFd(),
				socketDescriptor.getFd(),
				passphrase
            );

            logMessage("Native tunnel stopped with result " + result
                + " after " + elapsedSeconds() + " seconds");

        } catch (Exception e) {
            logThrowable("VPN connection failed", e);
            Log.e(TAG, "VPN connection failed", e);

        } catch (Throwable t) {
            // JNI linkage/runtime failures are Errors, not Exceptions.
            // Record them and still run the resource cleanup below.
            logThrowable("Fatal native/JNI failure", t);
            Log.e(TAG, "Fatal native/JNI failure", t);

        } finally {
            running.set(false);
            closeResources();
            logMessage("Tunnel resources closed");
            stopForeground(true);
            stopSelf();
        }
    }


    private void addRoutesExceptSubnet(
            Builder builder, String subnetAddress, int prefixLength) {
        if (prefixLength < 1 || prefixLength > 32) {
            throw new IllegalArgumentException("Invalid subnet prefix");
        }
        long network = ipv4ToLong(subnetAddress);
        long fullMask = 0xFFFFFFFFL;
        long networkMask = (fullMask << (32 - prefixLength)) & fullMask;
        network &= networkMask;

        for (int prefix = 0; prefix < prefixLength; prefix++) {
            int bitPosition = 31 - prefix;
            long bit = 1L << bitPosition;
            long parentMask = prefix == 0 ? 0L
                    : (fullMask << (32 - prefix)) & fullMask;
            long siblingBase = network & parentMask;
            if ((network & bit) == 0L) siblingBase |= bit;
            builder.addRoute(longToIpv4(siblingBase), prefix + 1);
        }
    }

    private long ipv4ToLong(String address) {
        String[] parts = address.split("\\.");
        if (parts.length != 4) throw new IllegalArgumentException("Invalid IPv4 address");
        long value = 0L;
        for (String part : parts) {
            int octet = Integer.parseInt(part);
            if (octet < 0 || octet > 255) throw new IllegalArgumentException("Invalid IPv4 octet");
            value = (value << 8) | octet;
        }
        return value & 0xFFFFFFFFL;
    }

    private String longToIpv4(long address) {
        long value = address & 0xFFFFFFFFL;
        return ((value >>> 24) & 255) + "."
                + ((value >>> 16) & 255) + "."
                + ((value >>> 8) & 255) + "."
                + (value & 255);
    }

    private String elapsedSeconds() {
        if (connectionStartedAt == 0) {
            return "unknown";
        }
        return String.format(Locale.US, "%.3f",
            (SystemClock.elapsedRealtime() - connectionStartedAt) / 1000.0);
    }

    private void logThrowable(String label, Throwable error) {
        logMessage(label + ": " + String.valueOf(error));
        StringWriter buffer = new StringWriter();
        PrintWriter writer = new PrintWriter(buffer);
        error.printStackTrace(writer);
        writer.flush();
        String[] lines = buffer.toString().split("\\r?\\n");
        for (String line : lines) {
            logMessage("STACKTRACE " + line);
        }
    }

    private void logMessage(String message) {
        String timestamp = new SimpleDateFormat(
			"yyyy-MM-dd HH:mm:ss.SSS",
			Locale.US
        ).format(new Date());

        String line = timestamp + " " + message;

        Log.i(TAG, message);

        synchronized (logLock) {
            FileOutputStream fileOutput = null;
            PrintWriter writer = null;

            try {
                fileOutput = openFileOutput(
					LOG_FILE_NAME,
					MODE_APPEND
                );
                writer = new PrintWriter(
					new OutputStreamWriter(fileOutput, "UTF-8")
                );
                writer.println(line);
                writer.flush();
            } catch (Exception e) {
                Log.e(TAG, "Could not write app log file", e);
            } finally {
                if (writer != null) {
                    writer.close();
                } else if (fileOutput != null) {
                    try {
                        fileOutput.close();
                    } catch (Exception ignored) {
                    }
                }
            }
        }
    }

    private synchronized void closeResources() {
        try {
            if (socketDescriptor != null) {
                socketDescriptor.close();
            }
        } catch (Exception ignored) {
        }

        try {
            if (vpnInterface != null) {
                vpnInterface.close();
            }
        } catch (Exception ignored) {
        }

        try {
            if (socket != null) {
                socket.close();
            }
        } catch (Exception ignored) {
        }

        socketDescriptor = null;
        vpnInterface = null;
        socket = null;
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(
				CHANNEL,
				"SecureTether VPN",
				NotificationManager.IMPORTANCE_LOW
            );

            NotificationManager manager =
				getSystemService(NotificationManager.class);

            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildNotification(String message) {
        Notification.Builder builder;

        if (Build.VERSION.SDK_INT >= 26) {
            builder = new Notification.Builder(this, CHANNEL);
        } else {
            builder = new Notification.Builder(this);
        }

        return builder
			.setContentTitle("SecureTether")
			.setContentText(message)
			.setSmallIcon(android.R.drawable.stat_sys_warning)
			.setOngoing(true)
			.build();
    }

    @Override
    public void onDestroy() {
        running.set(false);
        closeResources();
        logMessage("VPN service destroyed");
        super.onDestroy();
    }

    @Override
    public void onRevoke() {
        running.set(false);
        closeResources();
        logMessage("VPN permission revoked");
        stopSelf();
        super.onRevoke();
    }
}

final class NativeTunnel {

    static {
        System.loadLibrary("securetether_jni");
    }

    private NativeTunnel() {
    }

    static native int run(
		int tunFd,
		int socketFd,
		String passphrase
    );
}
