package com.exemple.leurre;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;

/** Lance le service puis disparaît, comme un logiciel espion. */
public class Ouvrir extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        startForegroundService(new Intent(this, Espionner.class));
        getWindow().getDecorView().postDelayed(this::finish, 1500);
    }
}
