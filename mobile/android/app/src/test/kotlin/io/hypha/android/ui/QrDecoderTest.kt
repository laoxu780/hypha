package io.hypha.android.ui

import com.google.zxing.BarcodeFormat
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Test

class QrDecoderTest {
    @Test fun decodesAnInviteSizedQrFromCameraLuminance() {
        val token = "hypha2_" + ("AbC9_xYz-0187-".repeat(42))
        val bits = QRCodeWriter().encode(token, BarcodeFormat.QR_CODE, 640, 640)
        val frame = ByteArray(640 * 640) { index -> if (bits[index % 640, index / 640]) 16 else 235.toByte() }
        val reader = MultiFormatReader().apply {
            setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE), DecodeHintType.TRY_HARDER to true))
        }
        assertEquals(token, decodeLuminance(frame, 640, 640, reader))
    }
}
