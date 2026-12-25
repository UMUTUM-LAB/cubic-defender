package com.umutumlab.nguba

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.ImageFormat
import android.graphics.Matrix
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Bundle
import android.os.Handler
import android.os.HandlerThread
import android.util.Size
import android.view.Gravity
import android.view.Surface
import android.view.TextureView
import android.widget.FrameLayout
import android.widget.TextView
import org.json.JSONTokener

/** Appareil photo pour lire un QR code. Aucune image n'est gardée ; rien n'est ouvert. */
class QrActivity : Activity(), TextureView.SurfaceTextureListener {
    private lateinit var vue: TextureView
    private lateinit var fil: HandlerThread
    private lateinit var poste: Handler
    private var camera: CameraDevice? = null
    private var lecteur: ImageReader? = null
    private var taille = Size(1280, 720)
    private var fini = false

    override fun onCreate(etat: Bundle?) {
        super.onCreate(etat)
        vue = TextureView(this)
        val texte = TextView(this).apply {
            text = Langue.dire("Placez le QR code au centre. Nguba vous dira où il mène avant de l'ouvrir.")
            setTextColor(0xFFFFFFFF.toInt())
            setBackgroundColor(0xB0000000.toInt())
            textSize = 16f
            gravity = Gravity.CENTER
            val m = (20 * resources.displayMetrics.density).toInt()
            setPadding(m, m, m, 2 * m)
        }
        setContentView(FrameLayout(this).apply {
            setBackgroundColor(0xFF000000.toInt())
            addView(vue)
            addView(texte, FrameLayout.LayoutParams(FrameLayout.LayoutParams.MATCH_PARENT, FrameLayout.LayoutParams.WRAP_CONTENT, Gravity.BOTTOM))
        })
    }

    override fun onResume() {
        super.onResume()
        active = true
        fil = HandlerThread("nguba-qr").apply { start() }
        poste = Handler(fil.looper)
        if (vue.isAvailable) ouvrir() else vue.surfaceTextureListener = this
    }

    override fun onPause() {
        super.onPause()
        vue.surfaceTextureListener = null
        runCatching { camera?.close() }
        camera = null
        runCatching { lecteur?.close() }
        lecteur = null
        fil.quitSafely()
        active = false
    }

    override fun onSurfaceTextureAvailable(s: SurfaceTexture, l: Int, h: Int) = ouvrir()
    override fun onSurfaceTextureSizeChanged(s: SurfaceTexture, l: Int, h: Int) = cadrer()
    override fun onSurfaceTextureDestroyed(s: SurfaceTexture) = true
    override fun onSurfaceTextureUpdated(s: SurfaceTexture) {}

    private fun rater(message: String) = runOnUiThread {
        if (!isFinishing) {
            setResult(RESULT_FIRST_USER, Intent().putExtra(TEXTE, message))
            finish()
        }
    }

    // Lancée par MainActivity, une fois l'autorisation accordée.
    @SuppressLint("MissingPermission")
    private fun ouvrir() {
        try {
            val cm = getSystemService(CameraManager::class.java)
            val id = cm.cameraIdList.firstOrNull { cm.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_BACK }
                ?: cm.cameraIdList.firstOrNull() ?: return rater("Ce téléphone n'a pas d'appareil photo")
            val c = cm.getCameraCharacteristics(id)
            // La plus grande image sans dépasser 1280 points : assez pour un QR code, léger à lire.
            taille = c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)!!.getOutputSizes(ImageFormat.YUV_420_888)
                .filter { it.width <= 1280 && it.height <= 1280 }.maxByOrNull { it.width * it.height } ?: taille
            val net = c.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES)?.contains(CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) == true
            cadrer()
            cm.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(d: CameraDevice) {
                    camera = d
                    runCatching { filmer(d, net) }.onFailure { rater("Appareil photo indisponible") }
                }
                override fun onDisconnected(d: CameraDevice) = d.close()
                override fun onError(d: CameraDevice, e: Int) { d.close(); rater("Appareil photo indisponible") }
            }, poste)
        } catch (e: Exception) {
            rater("Appareil photo indisponible")
        }
    }

    /** Remplit l'écran sans déformer l'image (l'écran est tenu en hauteur, le capteur est couché). */
    private fun cadrer() {
        val (l, h) = vue.width.toFloat() to vue.height.toFloat()
        if (l == 0f || h == 0f) return
        val (il, ih) = minOf(taille.width, taille.height).toFloat() to maxOf(taille.width, taille.height).toFloat()
        val e = maxOf(l / il, h / ih)
        vue.setTransform(Matrix().apply { setScale(il * e / l, ih * e / h, l / 2, h / 2) })
    }

    private fun filmer(d: CameraDevice, net: Boolean) {
        val r = ImageReader.newInstance(taille.width, taille.height, ImageFormat.YUV_420_888, 2)
        lecteur = r
        r.setOnImageAvailableListener({ lire(it) }, poste)
        val apercu = Surface((vue.surfaceTexture ?: return).apply { setDefaultBufferSize(taille.width, taille.height) })
        @Suppress("DEPRECATION")
        d.createCaptureSession(listOf(apercu, r.surface), object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(s: CameraCaptureSession) {
                val q = d.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply {
                    addTarget(apercu)
                    addTarget(r.surface)
                    if (net) set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE)
                }
                runCatching { s.setRepeatingRequest(q.build(), null, poste) }
            }
            override fun onConfigureFailed(s: CameraCaptureSession) = rater("Appareil photo indisponible")
        }, poste)
    }

    private fun lire(r: ImageReader) {
        val texte = (runCatching { r.acquireLatestImage() }.getOrNull() ?: return).use { i ->
            if (fini) return
            val p = i.planes[0]
            val b = ByteArray(p.buffer.remaining()).also { p.buffer.get(it) }
            JSONTokener(Noyau.qrLire(b, i.width, i.height, p.rowStride)).nextValue() as? String
        } ?: return
        fini = true
        runOnUiThread {
            setResult(RESULT_OK, Intent().putExtra(TEXTE, texte))
            finish()
        }
    }

    companion object {
        const val TEXTE = "texte"
        /** Notre propre usage de la caméra n'est pas un comportement à surveiller. */
        @Volatile var active = false
            private set
    }
}
