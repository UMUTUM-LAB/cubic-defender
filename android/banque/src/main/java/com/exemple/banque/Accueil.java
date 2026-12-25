package com.exemple.banque;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Contacte les serveurs demandés (`noms`, séparés par des virgules) et écrit le résultat dans le journal d'Android. */
public class Accueil extends Activity {
    @Override
    protected void onCreate(Bundle etat) {
        super.onCreate(etat);
        String noms = getIntent().getStringExtra("noms");
        if (noms == null) return;
        new Thread(() -> {
            for (String n : noms.split(",")) {
                String r;
                try {
                    // Un chiffre au début : une adresse, essayée sans question DNS.
                    if (Character.isDigit(n.charAt(0))) {
                        try (Socket s = new Socket()) {
                            s.connect(new InetSocketAddress(n, 53), 4000);
                        }
                        r = "joint";
                    } else {
                        r = InetAddress.getByName(n).getHostAddress();
                    }
                } catch (Exception e) {
                    r = "refusé";
                }
                Log.i("BanqueEssai", n + "=" + r);
            }
            Log.i("BanqueEssai", "fini " + getIntent().getStringExtra("tour"));
        }).start();
    }
}
