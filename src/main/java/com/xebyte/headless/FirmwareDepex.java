package com.xebyte.headless;

import com.xebyte.core.FirmwareGuidCodec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/** PI dependency expression body, without the FFS section header.
 * These are dispatch predicates/ordering constraints, not function calls. */
final class FirmwareDepex {
    enum Phase { PEI, DXE, MM }
    record Instruction(int offset, String opcode, String guid, String guidKind) {}
    record Expression(Phase phase, boolean scheduleOnRequest, String form,
                      List<Instruction> instructions) {}
    static final int MAX_BYTES = 64 * 1024;
    private static final int MAX_TERMS = 4096;

    private static String guid(ByteBuffer input) {
        if (input.remaining() < 16) throw new IllegalArgumentException("Truncated DEPEX GUID");
        var id=FirmwareGuidCodec.decode(input.array(),input.arrayOffset()+input.position());
        input.position(input.position()+16);
        return id.toString();
    }

    static Expression parse(byte[] bytes, Phase phase) {
        if (bytes.length == 0 || bytes.length > MAX_BYTES)
            throw new IllegalArgumentException("DEPEX body size outside bounds");
        var input = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        var instructions = new ArrayList<Instruction>();
        int depth = 0;
        boolean sor = false;
        while (input.hasRemaining()) {
            int offset = input.position();
            int op = Byte.toUnsignedInt(input.get());
            if (instructions.size() >= MAX_TERMS)
                throw new IllegalArgumentException("DEPEX term budget exceeded");
            String opcode;
            String id = null;
            String kind = null;
            switch (op) {
                case 0, 1 -> {
                    if (phase == Phase.PEI || offset != 0)
                        throw new IllegalArgumentException("Invalid DEPEX ordering opcode");
                    opcode = op == 0 ? "BEFORE" : "AFTER";
                    id = guid(input);
                    if (input.remaining() != 1 || input.get() != 8)
                        throw new IllegalArgumentException("Ordering DEPEX must end after GUID");
                    instructions.add(new Instruction(offset, opcode, id, "ffs_file"));
                    instructions.add(new Instruction(input.position() - 1, "END", null, null));
                    return new Expression(phase, false, "ordering", List.copyOf(instructions));
                }
                case 2 -> {
                    opcode = "PUSH";
                    id = guid(input);
                    kind = switch (phase) {
                        case PEI -> "ppi";
                        case DXE -> "protocol";
                        case MM -> "mm_or_uefi_protocol";
                    };
                    depth++;
                }
                case 3, 4 -> {
                    opcode = op == 3 ? "AND" : "OR";
                    if (depth < 2) throw new IllegalArgumentException("DEPEX stack underflow");
                    depth--;
                }
                case 5 -> {
                    opcode = "NOT";
                    if (depth < 1) throw new IllegalArgumentException("DEPEX stack underflow");
                }
                case 6, 7 -> { opcode = op == 6 ? "TRUE" : "FALSE"; depth++; }
                case 8 -> {
                    if (depth != 1 || input.hasRemaining())
                        throw new IllegalArgumentException("Invalid DEPEX terminal stack or trailing bytes");
                    instructions.add(new Instruction(offset, "END", null, null));
                    return new Expression(phase, sor, "predicate", List.copyOf(instructions));
                }
                case 9 -> {
                    if (phase != Phase.DXE || offset != 0)
                        throw new IllegalArgumentException("SOR requires first opcode of DXE DEPEX");
                    opcode = "SOR";
                    sor = true;
                }
                default -> throw new IllegalArgumentException("Unknown DEPEX opcode at " + offset);
            }
            instructions.add(new Instruction(offset, opcode, id, kind));
        }
        throw new IllegalArgumentException("Missing DEPEX END");
    }

    private FirmwareDepex() {}
}
