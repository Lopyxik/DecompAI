// Bounded static function/call export. Input programs are never executed.
// @category DecompAI
import com.google.gson.*;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class DecompAIExport extends HeadlessScript {
    private final JsonObject result = new JsonObject();
    private final JsonArray limits = new JsonArray();
    private final JsonArray functions = new JsonArray();
    private final List<Function> candidates = new ArrayList<>();
    private final Map<Long, JsonObject> records = new HashMap<>();
    private Path output;
    private long rva(Address a) { return a.subtract(currentProgram.getImageBase()); }
    private String bounded(String s) { return s == null ? "" : s.substring(0, Math.min(s.length(), 512)); }
    private void exportAssembly(Function f) throws Exception {
        JsonArray assembly = new JsonArray();
        InstructionIterator instructions = currentProgram.getListing().getInstructions(f.getBody(), true);
        while (instructions.hasNext() && assembly.size() < 256) {
            monitor.checkCancelled();
            Instruction instruction = instructions.next();
            JsonObject line = new JsonObject();
            line.addProperty("rva", rva(instruction.getAddress()));
            line.addProperty("asm", bounded(instruction.toString()));
            assembly.add(line);
        }
        JsonObject row = records.get(rva(f.getEntryPoint()));
        row.add("assembly", assembly);
        row.addProperty("assembly_truncated", instructions.hasNext());
    }

    private void save() throws Exception {
        Path tmp = output.resolveSibling(output.getFileName() + ".tmp");
        Files.writeString(tmp, new Gson().toJson(result), StandardCharsets.UTF_8);
        Files.move(tmp, output, StandardCopyOption.REPLACE_EXISTING);
    }
    @Override public void run() throws Exception {
        output = Path.of(getScriptArgs()[0]);
        result.addProperty("sample_sha256", currentProgram.getExecutableSHA256());
        result.addProperty("language", currentProgram.getLanguageID().toString());
        result.addProperty("image_base", currentProgram.getImageBase().getOffset());
        result.addProperty("function_count", currentProgram.getFunctionManager().getFunctionCount());
        result.addProperty("export_complete", false);
        result.add("functions", functions);
        result.add("limits", limits);
        if (analysisTimeoutOccurred()) limits.add("Автоанализ ограничен 50 секундами.");
        FunctionManager manager = currentProgram.getFunctionManager();
        FunctionIterator iterator = manager.getFunctions(true);
        int instructions = 0, calls = 0, unresolved = 0;
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            if (functions.size() >= 2000 || instructions >= 100000 || calls >= 20000) {
                limits.add("Достигнут предел: 2000 функций, 100000 инструкций или 20000 ссылок вызовов.");
                break;
            }
            Function f = iterator.next();
            JsonObject row = new JsonObject();
            row.addProperty("name", bounded(f.getName()));
            row.addProperty("rva", rva(f.getEntryPoint()));
            row.addProperty("size", f.getBody().getNumAddresses());
            JsonArray edges = new JsonArray();
            row.add("calls", edges);
            functions.add(row);
            records.put(rva(f.getEntryPoint()), row);
            boolean externalCall = false;
            int functionUnresolved = 0;
            InstructionIterator insns = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (insns.hasNext() && instructions < 100000 && calls < 20000) {
                monitor.checkCancelled();
                Instruction insn = insns.next();
                instructions++;
                if (!insn.getFlowType().isCall()) continue;
                boolean resolved = false;
                Set<String> seen = new HashSet<>();
                for (Reference ref : insn.getReferencesFrom()) {
                    if (calls >= 20000) break;
                    if (!ref.getReferenceType().isCall() && !ref.getReferenceType().isData()) continue;
                    Function target = manager.getReferencedFunction(ref.getToAddress());
                    if (target == null) continue;
                    if (target.isThunk()) target = target.getThunkedFunction(true);
                    if (target == null || !seen.add(target.getEntryPoint().toString())) continue;
                    JsonObject call = new JsonObject();
                    call.addProperty("rva", rva(insn.getAddress()));
                    call.addProperty("name", bounded(target.getName()));
                    call.addProperty("external", target.isExternal());
                    if (target.isExternal()) {
                        call.addProperty("library", bounded(target.getExternalLocation().getLibraryName()));
                        externalCall = true;
                    } else call.addProperty("target_rva", rva(target.getEntryPoint()));
                    edges.add(call);
                    calls++;
                    resolved = true;
                }
                if (!resolved) { unresolved++; functionUnresolved++; }
            }
            row.addProperty("unresolved_calls", functionUnresolved);
            row.addProperty("calls_truncated", insns.hasNext());
            if (!f.isThunk()) {
                if (externalCall) candidates.add(0, f);
                else candidates.add(f);
            }
        }
        result.addProperty("exported_functions", functions.size());
        if (instructions >= 100000 || calls >= 20000) limits.add("Проверка кода достигла лимита инструкций или ссылок вызовов.");
        result.addProperty("instruction_count", instructions);
        result.addProperty("call_count", calls);
        result.addProperty("unresolved_calls", unresolved);
        if (functions.size() == 0) limits.add("Функции с кодом не восстановлены.");
        if (unresolved > 0) limits.add("Часть вызовов не разрешена статически: " + unresolved + ".");
        save(); // Keep the call graph if the code export is interrupted.
        List<Function> selected = candidates.subList(0, Math.min(8, candidates.size()));
        for (Function f : selected) exportAssembly(f);
        save(); // Preserve calls and assembly if the decompiler reaches its limit.
        DecompInterface decompiler = new DecompInterface();
        int count = 0;
        try {
            if (!decompiler.openProgram(currentProgram)) {
                limits.add("Декомпилятор не открыл программу: " + bounded(decompiler.getLastMessage()));
            } else {
                for (Function f : selected) {
                    monitor.checkCancelled();
                    JsonObject row = records.get(rva(f.getEntryPoint()));
                    DecompileResults decomp = decompiler.decompileFunction(f, 3, monitor);
                    if (decomp.decompileCompleted() && decomp.getDecompiledFunction() != null) {
                        String code = decomp.getDecompiledFunction().getC();
                        row.addProperty("decompiled", code.substring(0, Math.min(12000, code.length())));
                        if (code.length() > 12000) limits.add("Декомпиляция " + bounded(f.getName()) + " сокращена до 12000 символов.");
                        count++;
                    } else {
                        row.addProperty("decompile_error", bounded(decomp.getErrorMessage()));
                        limits.add("Декомпиляция функции " + bounded(f.getName()) + " не завершена.");
                    }
                    result.addProperty("decompiled_functions", count);
                    save();
                }
            }
        } finally { decompiler.dispose(); }
        if (candidates.size() > 8) limits.add("Декомпилированы только выбранные функции, не более 8.");
        result.addProperty("decompiled_functions", count);
        result.addProperty("export_complete", true);
        save();
    }
}
