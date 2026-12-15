// Export static function summaries and bounded disassembly; no sample execution.
//@category VISTA
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.io.*;
public class VistaReport extends GhidraScript {
 public void run() throws Exception {
  try (PrintWriter w=new PrintWriter(new File(getScriptArgs()[0]), "UTF-8")) {
   w.println("Program: " + currentProgram.getName());
   w.println("Language: " + currentProgram.getLanguageID());
   FunctionIterator it=currentProgram.getFunctionManager().getFunctions(true);
   int n=0;
   while(it.hasNext() && n++<100 && !monitor.isCancelled()) {
    Function f=it.next(); w.println("\nFUNCTION " + f.getEntryPoint()+" "+f.getName());
    InstructionIterator ins=currentProgram.getListing().getInstructions(f.getBody(),true);
    int k=0;while(ins.hasNext() && k++<100){Instruction i=ins.next();w.println(i.getAddress()+"  "+i);}
   }
  }
 }
}
