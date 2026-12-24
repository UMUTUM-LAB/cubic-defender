package com.umutumlab.nguba

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.ImageFormat
import android.graphics.SurfaceTexture
import android.hardware.camera2.CameraCaptureSession
import android.hardware.camera2.CameraCharacteristics
import android.hardware.camera2.CameraDevice
import android.hardware.camera2.CameraManager
import android.hardware.camera2.CaptureRequest
import android.media.ImageReader
import android.os.Handler
import android.os.HandlerThread
import android.util.Base64
import android.util.Size
import android.view.Surface
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File

/**
 * Photo par la caméra avant quand la sirène de l'alarme sonne, si l'utilisateur l'a accepté.
 * Les photos restent dans le dossier privé de Nguba.
 */
object Photo {
    private const val GARDEES = 12
    /** Le temps que la lumière se règle, puis deux autres essais : le visage n'est pas toujours là. */
    private val INSTANTS = longArrayOf(1200, 3000, 6000)
    private val dossier get() = File(NgubaApp.instance.filesDir, "voleur")

    /** Notre propre usage de la caméra n'est pas un comportement à surveiller. */
    @Volatile var active = false
        private set

    fun permise(c: Context) = c.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

    // Les appelants vérifient [permise].
    @SuppressLint("MissingPermission")
    fun prendre(c: Context) {
        if (active || !permise(c)) return
        active = true
        val fil = HandlerThread("nguba-photo").apply { start() }
        val h = Handler(fil.looper)
        var camera: CameraDevice? = null
        var lecteur: ImageReader? = null
        var apercu: Surface? = null
        var prises = 0
        val finir = Runnable {
            runCatching { camera?.close() }
            runCatching { lecteur?.close() }
            apercu?.release()
            fil.quitSafely()
            // L'arrêt de la caméra est annoncé un peu plus tard par Android.
            Handler(c.mainLooper).postDelayed({ active = false }, 2000)
            if (prises > 0) Memoire.journal("attention", if (prises > 1) "$prises photos prises pendant l'alarme" else "Une photo prise pendant l'alarme", "À voir dans l'écran de l'alarme antivol.")
            else Memoire.journal("info", "Aucune photo prise pendant l'alarme", "La caméra avant n'était pas disponible.")
        }
        h.postDelayed(finir, INSTANTS.last() + 2500)
        try {
            val cm = c.getSystemService(CameraManager::class.java)
            val id = cm.cameraIdList.firstOrNull { cm.getCameraCharacteristics(it).get(CameraCharacteristics.LENS_FACING) == CameraCharacteristics.LENS_FACING_FRONT } ?: return
            val infos = cm.getCameraCharacteristics(id)
            val tailles = infos.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP)!!.getOutputSizes(ImageFormat.JPEG)
            val t = tailles.filter { maxOf(it.width, it.height) <= 1920 }.maxByOrNull { it.width * it.height } ?: tailles.minByOrNull { it.width * it.height } ?: Size(640, 480)
            val sens = infos.get(CameraCharacteristics.SENSOR_ORIENTATION) ?: 0
            val r = ImageReader.newInstance(t.width, t.height, ImageFormat.JPEG, 2)
            lecteur = r
            r.setOnImageAvailableListener({ l ->
                runCatching {
                    l.acquireNextImage()?.use { i ->
                        val b = i.planes[0].buffer
                        garder(ByteArray(b.remaining()).also(b::get))
                        prises++
                    }
                }
            }, h)
            val s = Surface(SurfaceTexture(0).apply { setDefaultBufferSize(640, 480) })
            apercu = s
            cm.openCamera(id, object : CameraDevice.StateCallback() {
                override fun onOpened(d: CameraDevice) {
                    camera = d
                    runCatching { ouvrir(d, s, r.surface, sens, h) }
                }
                override fun onDisconnected(d: CameraDevice) = d.close()
                override fun onError(d: CameraDevice, e: Int) = d.close()
            }, h)
        } catch (e: Exception) {
            // [finir] note l'échec.
        }
    }

    private fun ouvrir(d: CameraDevice, apercu: Surface, photo: Surface, sens: Int, h: Handler) {
        @Suppress("DEPRECATION")
        d.createCaptureSession(listOf(apercu, photo), object : CameraCaptureSession.StateCallback() {
            override fun onConfigured(s: CameraCaptureSession) {
                runCatching { s.setRepeatingRequest(d.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW).apply { addTarget(apercu) }.build(), null, h) }
                for (t in INSTANTS) h.postDelayed({
                    runCatching {
                        s.capture(d.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE).apply {
                            addTarget(photo)
                            // Téléphone supposé tenu droit.
                            set(CaptureRequest.JPEG_ORIENTATION, sens)
                            set(CaptureRequest.JPEG_QUALITY, 85.toByte())
                        }.build(), null, h)
                    }
                }, t)
            }
            override fun onConfigureFailed(s: CameraCaptureSession) {}
        }, h)
    }

    private fun garder(jpeg: ByteArray) {
        dossier.mkdirs()
        File(dossier, "${System.currentTimeMillis()}.jpg").writeBytes(jpeg)
        fichiers().drop(GARDEES).forEach { it.delete() }
    }

    /** De la plus récente à la plus ancienne. */
    private fun fichiers() = dossier.listFiles().orEmpty().filter { it.extension == "jpg" }.sortedByDescending { it.name }

    fun liste() = JSONArray(fichiers().mapNotNull { f ->
        val b = BitmapFactory.decodeFile(f.path, BitmapFactory.Options().apply { inSampleSize = 2 }) ?: return@mapNotNull null
        val sens = runCatching { android.media.ExifInterface(f.path).getAttributeInt(android.media.ExifInterface.TAG_ORIENTATION, 1) }.getOrDefault(1)
        val m = android.graphics.Matrix().apply { postRotate(when (sens) { 3 -> 180f; 6 -> 90f; 8 -> 270f; else -> 0f }) }
        val o = ByteArrayOutputStream()
        Bitmap.createBitmap(b, 0, 0, b.width, b.height, m, true).compress(Bitmap.CompressFormat.JPEG, 80, o)
        JSONObject().put("date", f.nameWithoutExtension.toLong()).put("image", "data:image/jpeg;base64," + Base64.encodeToString(o.toByteArray(), Base64.NO_WRAP))
    })

    fun supprimer() = fichiers().forEach { it.delete() }
}
