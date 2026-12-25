package com.exemple.leurre;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;

/** Écran de connexion factice, pour essayer le remplissage automatique. Rien n'est envoyé. */
public class Connexion extends Activity {
    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (getIntent().getBooleanExtra("web", false)) {
            page();
            return;
        }
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(40, 220, 40, 0);
        EditText nom = champ(l, "champ-nom", InputType.TYPE_CLASS_TEXT);
        EditText mot = champ(l, "champ-mot", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Button entrer = new Button(this);
        entrer.setText("Entrer");
        entrer.setAllCaps(false);
        entrer.setOnClickListener(v -> {
            Log.i("leurre", "connexion " + nom.getText() + "/" + mot.getText());
            finish();
        });
        l.addView(entrer, 0);
        setContentView(l);
    }

    private EditText champ(LinearLayout l, String nom, int type) {
        EditText e = new EditText(this);
        e.setContentDescription(nom);
        e.setInputType(type);
        l.addView(e);
        return e;
    }

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    private void page() {
        WebView w = new WebView(this);
        w.getSettings().setJavaScriptEnabled(true);
        w.addJavascriptInterface(this, "Leurre");
        w.loadDataWithBaseURL("https://exemple.org/", "<meta name=viewport content='width=device-width'><style>body{margin:0;padding-top:100px}input{display:block;width:100%;height:60px;font-size:20px;box-sizing:border-box}</style>"
            + "<form><input type=email name=mail oninput=dire()><input type=password name=mot oninput=dire()></form>"
            + "<script>function dire(){var i=document.querySelectorAll('input');Leurre.dire(i[0].value+'/'+i[1].value)}</script>", "text/html", "utf-8", null);
        setContentView(w);
    }

    @JavascriptInterface
    public void dire(String t) {
        Log.i("leurre", "page " + t);
    }
}
