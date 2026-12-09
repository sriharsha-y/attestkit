package io.github.sriharshay.attestkit

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class BindingTest {
    @Test
    fun clientDataIsBodyThenChallenge() {
        val c = byteArrayOf(1, 2, 3)
        assertArrayEquals("ab".toByteArray() + c, Binding.clientData("ab", c))
    }

    @Test
    fun base64UrlRoundTrips() {
        for (n in 0..40) {
            val data = ByteArray(n) { (it * 37 + 11).toByte() }
            assertArrayEquals(data, Base64Url.decode(Base64Url.encode(data)))
        }
        assertEquals("-_8", Base64Url.encode(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
        assertEquals("+/8=", Base64Url.encodeStandard(byteArrayOf(0xfb.toByte(), 0xff.toByte())))
        assertArrayEquals(byteArrayOf(0xfb.toByte(), 0xff.toByte()), Base64Url.decode("+/8="))
    }

    @Test
    fun requestHashMatchesServerConvention() {
        // Same vector as the Node verifier: sha256("{}" || 0x00*32) as base64url without padding.
        val hash = Binding.requestHash("{}", ByteArray(32))
        assertEquals(43, hash.length)
        assertEquals(Base64Url.encode(Binding.sha256("{}".toByteArray() + ByteArray(32))), hash)
    }
}
