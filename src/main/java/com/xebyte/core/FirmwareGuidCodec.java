package com.xebyte.core;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.framework.Application;

import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.UUID;

/** Firmware Utils is installed by Docker but optional for standalone Ghidra.
 * Keep the extension out of the plugin JAR and use its own class loader's DB. */
public final class FirmwareGuidCodec {
    private record Api(Method read,Method contains,Method name) {}
    private static final Api API=bind();

    private static Api bind() {
        try {
            var c=Class.forName("firmware.common.UUIDUtils",false,FirmwareGuidCodec.class.getClassLoader());
            return new Api(c.getMethod("fromBinaryReader",BinaryReader.class),
                c.getMethod("dbContains",UUID.class),c.getMethod("getName",UUID.class));
        } catch (ClassNotFoundException absent) {
            return null;
        } catch (NoSuchMethodException incompatible) {
            throw new IllegalStateException("Unsupported Firmware Utils UUID API",incompatible);
        }
    }

    static boolean available() {
        return API!=null && Application.isInitialized() &&
            Application.getModuleRootDir("ghidra-firmware-utils")!=null;
    }

    static String lookup(UUID id) {
        try {
            return (boolean)API.contains().invoke(null,id) ? (String)API.name().invoke(null,id) : null;
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException("Firmware Utils GUID lookup failed",e);
        }
    }

    public static UUID decode(byte[] bytes,int offset) {
        java.util.Objects.checkFromIndexSize(offset,16,bytes.length);
        if (available()) {
            try (var provider=new ByteArrayProvider(bytes)) {
                var reader=new BinaryReader(provider,true);
                reader.setPointerIndex(offset);
                return (UUID)API.read().invoke(null,reader);
            } catch (Exception e) {
                throw new IllegalStateException("Firmware Utils GUID decode failed",e);
            }
        }
        // Standalone DEPEX and already typed projects do not require a GUID database.
        var b=ByteBuffer.wrap(bytes,offset,16).order(ByteOrder.LITTLE_ENDIAN);
        long high=Integer.toUnsignedLong(b.getInt())<<32 |
            (long)Short.toUnsignedInt(b.getShort())<<16 | Short.toUnsignedInt(b.getShort());
        return new UUID(high,b.order(ByteOrder.BIG_ENDIAN).getLong());
    }

    private FirmwareGuidCodec() {}
}
