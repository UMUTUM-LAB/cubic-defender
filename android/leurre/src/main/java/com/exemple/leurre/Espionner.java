package com.exemple.leurre;

import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Intent;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.MediaRecorder;
import android.os.Handler;
import android.os.IBinder;
import android.util.Log;

/** Allume le micro puis la caméra sans rien lire ni garder. */
public class Espionner extends Service {
    private final Handler fil = new Handler();

    @Override
    @SuppressLint("MissingPermission")
    public int onStartCommand(Intent i, int drapeaux, int id) {
        getSystemService(NotificationManager.class).createNotificationChannel(new NotificationChannel("a", "Essai", NotificationManager.IMPORTANCE_LOW));
        startForeground(1, new Notification.Builder(this, "a").setSmallIcon(android.R.drawable.ic_menu_info_details).setContentTitle("Essai").build());
        fil.postDelayed(() -> {
            int taille = 4 * AudioRecord.getMinBufferSize(16000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
            AudioRecord micro = new AudioRecord(MediaRecorder.AudioSource.MIC, 16000, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT, taille);
            micro.startRecording();
            fil.postDelayed(() -> { micro.stop(); micro.release(); }, 8000);
        }, 4000);
        fil.postDelayed(this::camera, 15000);
        new Thread(this::reseau).start();
        fil.postDelayed(this::stopSelf, 28000);
        return START_NOT_STICKY;
    }

    /** Un site ordinaire, puis le nom d'un serveur d'espion connu : Nguba doit le refuser. */
    private void reseau() {
        try (java.net.Socket s = new java.net.Socket()) {
            s.connect(new java.net.InetSocketAddress("example.com", 443), 15000);
            Log.i("leurre", "reseau normal=ok");
        } catch (Exception e) {
            Log.e("leurre", "reseau normal=" + e);
        }
        try {
            Log.i("leurre", "reseau arnaque=" + java.net.InetAddress.getByName("mon-espace-orange.info"));
        } catch (Exception e) {
            Log.i("leurre", "reseau arnaque=refus");
        }
        try {
            Log.i("leurre", "reseau espion=" + java.net.InetAddress.getByName("cp.spystealth.com"));
        } catch (Exception e) {
            Log.i("leurre", "reseau espion=refus");
        }
    }

    @SuppressLint("MissingPermission")
    private void camera() {
        try {
            CameraManager m = getSystemService(CameraManager.class);
            m.openCamera(m.getCameraIdList()[0], new CameraDevice.StateCallback() {
                @Override public void onOpened(CameraDevice c) { fil.postDelayed(c::close, 8000); }
                @Override public void onDisconnected(CameraDevice c) { c.close(); }
                @Override public void onError(CameraDevice c, int e) { Log.e("leurre", "caméra : erreur " + e); c.close(); }
            }, fil);
        } catch (Exception e) {
            Log.e("leurre", "caméra", e);
        }
    }

    @Override
    public IBinder onBind(Intent i) { return null; }
}
