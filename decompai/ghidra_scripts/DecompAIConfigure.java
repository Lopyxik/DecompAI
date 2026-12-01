// Configure offline analysis of an imported file. Never execute sample code.
// @category DecompAI
import ghidra.app.script.GhidraScript;

public class DecompAIConfigure extends GhidraScript {
    @Override public void run() throws Exception {
        for (var entry : getCurrentAnalysisOptionsAndValues(currentProgram).entrySet()) {
            if (entry.getKey().toLowerCase(java.util.Locale.ROOT).contains("pdb")
                    && (entry.getValue().equals("true") || entry.getValue().equals("false"))) {
                setAnalysisOption(currentProgram, entry.getKey(), "false");
            }
        }
    }
}
