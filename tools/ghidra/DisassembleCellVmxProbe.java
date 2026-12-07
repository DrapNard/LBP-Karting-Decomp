// Private headless probe for a temporary Cell VMX SLEIGH overlay.
// Arguments: start address, inclusive end address.
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;
import java.util.Map;
import java.util.TreeMap;

public class DisassembleCellVmxProbe extends ghidra.app.script.GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("expected START and inclusive END arguments");
        }
        long startValue = Long.decode(args[0]);
        long endValue = Long.decode(args[1]);
        if (endValue < startValue) {
            throw new IllegalArgumentException("END precedes START");
        }
        Address start = toAddr(startValue);
        Address end = toAddr(endValue);
        DisassembleCommand command = new DisassembleCommand(start, new AddressSet(start, end), true);
        boolean applied = command.applyTo(currentProgram, monitor);

        long decodedBytes = 0;
        long instructionCount = 0;
        long gapBytes = 0;
        Map<String, Long> cellOpcodes = new TreeMap<>();
        Address cursor = start;
        while (cursor.compareTo(end) <= 0) {
            Instruction instruction = currentProgram.getListing().getInstructionAt(cursor);
            if (instruction == null) {
                gapBytes += 4;
                cursor = cursor.add(4);
                continue;
            }
            instructionCount++;
            decodedBytes += instruction.getLength();
            String mnemonic = instruction.getMnemonicString().toLowerCase();
            if (mnemonic.startsWith("lvlx") || mnemonic.startsWith("lvrx")
                    || mnemonic.startsWith("stvlx") || mnemonic.startsWith("stvrx")) {
                cellOpcodes.put(mnemonic, cellOpcodes.getOrDefault(mnemonic, 0L) + 1);
            }
            cursor = instruction.getMaxAddress().next();
        }
        println("CELL_VMX_PROBE {\"start\":\"" + start + "\",\"end_inclusive\":\"" + end
                + "\",\"disassemble_command_applied\":" + applied
                + ",\"decoded_instructions\":" + instructionCount
                + ",\"decoded_bytes\":" + decodedBytes
                + ",\"unfilled_word_bytes\":" + gapBytes
                + ",\"cell_vmx_opcode_counts\":" + jsonMap(cellOpcodes) + "}");
    }

    private String jsonMap(Map<String, Long> values) {
        StringBuilder builder = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Long> entry : values.entrySet()) {
            if (!first) builder.append(',');
            first = false;
            builder.append('"').append(entry.getKey()).append("\":").append(entry.getValue());
        }
        return builder.append('}').toString();
    }
}
