package main

import(
 "bytes"
 "encoding/hex"
 "encoding/json"
 "errors"
 "os"
 "path/filepath"
 "strings"
 "testing"
 "time"

 "github.com/Leonidas144k/kgaga/internal/audit"
 "github.com/Leonidas144k/kgaga/internal/ledger"
)

type inspectFixture struct{
 args []string
 journal *ledger.AnchoredJournal
 journalDir,checkpointDir,privateDir string
}
func setupInspect(t *testing.T)inspectFixture{
 t.Helper()
 root:=t.TempDir()
 if err:=os.Chmod(root,0700);err!=nil{t.Fatal(err)}
 private:=filepath.Join(root,"private")
 if err:=os.Mkdir(private,0700);err!=nil{t.Fatal(err)}
 keys:=filepath.Join(private,"independent-trust")
 if err:=os.Mkdir(keys,0700);err!=nil{t.Fatal(err)}
 chain,err:=ledger.GenerateKey();if err!=nil{t.Fatal(err)}
 witness,err:=ledger.GenerateKey();if err!=nil{t.Fatal(err)}
 stream,err:=ledger.GenerateStreamID();if err!=nil{t.Fatal(err)}
 jdir:=filepath.Join(private,"journal")
 cdir:=filepath.Join(private,"checkpoint")
 j,err:=ledger.InitAnchoredJournal(jdir,cdir,chain,witness,stream)
 if err!=nil{t.Fatal(err)}
 ev:=audit.Event{Schema:"kgaga.vault.audit.v1",
  Timestamp:time.Now().UTC().Format(time.RFC3339Nano),
  AttemptID:"0123456789abcdef0123456789abcdef",
  Action:"credential_use",Phase:"denied",
  Actor:"agent",VaultID:"synthetic-vault",AgentID:"agent"}
 if _,err:=j.Append(ev);err!=nil{t.Fatal(err)}
 head,err:=j.Head();if err!=nil{t.Fatal(err)}
 keyFile:=filepath.Join(keys,"chain.hex")
 witnessFile:=filepath.Join(keys,"witness.hex")
 headFile:=filepath.Join(keys,"expected.json")
 if err:=os.WriteFile(keyFile,[]byte(hex.EncodeToString(chain[:])+"\n"),0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(witnessFile,[]byte(hex.EncodeToString(witness[:])+"\n"),0600);err!=nil{t.Fatal(err)}
 raw,err:=json.Marshal(head);if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(headFile,append(raw,'\n'),0600);err!=nil{t.Fatal(err)}
 args:=[]string{"--journal-dir",jdir,"--checkpoint-dir",cdir,
  "--chain-key-file",keyFile,"--witness-key-file",witnessFile,"--expected-head-file",headFile}
 return inspectFixture{args:args,journal:j,journalDir:jdir,checkpointDir:cdir,privateDir:keys}
}
func TestLedgerInspectOfflineAndNoWrites(t *testing.T){
 f:=setupInspect(t)
 var out bytes.Buffer
 if err:=inspectLedgerArgs(f.args,&out);err==nil{t.Fatal("active writer was inspected")}
 if err:=f.journal.Close();err!=nil{t.Fatal(err)}
 jp:=filepath.Join(f.journalDir,"ledger.jsonl")
 cp:=filepath.Join(f.checkpointDir,"checkpoint.json")
 beforeJ,err:=os.ReadFile(jp);if err!=nil{t.Fatal(err)}
 beforeC,err:=os.ReadFile(cp);if err!=nil{t.Fatal(err)}
 out.Reset()
 if err:=inspectLedgerArgs(f.args,&out);err!=nil{t.Fatal(err)}
 var result inspectOutput
 if err:=json.Unmarshal(out.Bytes(),&result);err!=nil{t.Fatal(err)}
 if result.Status!="verified" || result.Sequence!=1 ||
  !result.CheckpointMatch || !result.ReadOnly{t.Fatal("unexpected verifier output")}
 afterJ,err:=os.ReadFile(jp);if err!=nil{t.Fatal(err)}
 afterC,err:=os.ReadFile(cp);if err!=nil{t.Fatal(err)}
 if !bytes.Equal(beforeJ,afterJ) || !bytes.Equal(beforeC,afterC){t.Fatal("inspector modified evidence")}
 if _,err:=os.Lstat(filepath.Join(f.journalDir,".writer-lock"));!errors.Is(err,os.ErrNotExist){t.Fatal("inspection created writer lock")}
 if _,err:=os.Lstat(filepath.Join(f.checkpointDir,".checkpoint-lock"));!errors.Is(err,os.ErrNotExist){t.Fatal("inspection created checkpoint lock")}
}
func TestLedgerInspectRejectsStaleOrModifiedEvidence(t *testing.T){
 for _,which:=range []string{"head","journal","checkpoint","chainkey","witnesskey"}{
  t.Run(which,func(t *testing.T){
   f:=setupInspect(t)
   if err:=f.journal.Close();err!=nil{t.Fatal(err)}
   p:=""
   switch which {
   case "head":p=filepath.Join(f.privateDir,"expected.json")
   case "journal":p=filepath.Join(f.journalDir,"ledger.jsonl")
   case "checkpoint":p=filepath.Join(f.checkpointDir,"checkpoint.json")
   case "chainkey":p=filepath.Join(f.privateDir,"chain.hex")
   case "witnesskey":p=filepath.Join(f.privateDir,"witness.hex")
   }
   if which=="head" {
    raw,err:=os.ReadFile(p);if err!=nil{t.Fatal(err)}
    var expected ledger.Head
    if err:=json.Unmarshal(raw,&expected);err!=nil{t.Fatal(err)}
    expected.Sequence=0
    changed,err:=json.Marshal(expected);if err!=nil{t.Fatal(err)}
    if err:=os.WriteFile(p,append(changed,'\n'),0600);err!=nil{t.Fatal(err)}
   }else{
    raw,err:=os.ReadFile(p);if err!=nil{t.Fatal(err)}
    if len(raw)<3{t.Fatal("fixture short")}
    raw[2]^=1
    if err:=os.WriteFile(p,raw,0600);err!=nil{t.Fatal(err)}
   }
   var out bytes.Buffer
   if err:=inspectLedgerArgs(f.args,&out);err==nil{t.Fatal("mutated inspection input accepted")}
   if out.Len()!=0{t.Fatal("sensitive verification details emitted on failure")}
  })
 }
}
func TestLedgerInspectRejectsUnprotectedFilesAndUnsafePaths(t *testing.T){
 f:=setupInspect(t)
 if err:=f.journal.Close();err!=nil{t.Fatal(err)}
 key:=filepath.Join(f.privateDir,"chain.hex")
 if err:=os.Chmod(key,0644);err!=nil{t.Fatal(err)}
 if err:=inspectLedgerArgs(f.args,&bytes.Buffer{});err==nil{t.Fatal("world-readable chain key accepted")}
 if err:=os.Chmod(key,0600);err!=nil{t.Fatal(err)}
 linked:=filepath.Join(f.privateDir,"chain-link")
 if err:=os.Symlink(key,linked);err!=nil{t.Fatal(err)}
 args:=append([]string{},f.args...)
 args[5]=linked
 if err:=inspectLedgerArgs(args,&bytes.Buffer{});err==nil{t.Fatal("symlink accepted")}
 args=append([]string{},f.args...)
 args[5]=filepath.Join(f.journalDir,"key.hex")
 if err:=inspectLedgerArgs(args,&bytes.Buffer{});err==nil{t.Fatal("key located within journal accepted")}
 args=append([]string{},f.args...)
 args[5]=f.args[7]
 if err:=inspectLedgerArgs(args,&bytes.Buffer{});err==nil{t.Fatal("shared chain and witness key accepted")}
 if err:=inspectLedgerArgs([]string{},&bytes.Buffer{});err==nil{t.Fatal("missing required flags accepted")}
}

func TestLedgerInspectHelpWithoutLedgerFiles(t *testing.T){
 for _,argument:=range []string{"--help","-h"}{
  t.Run(argument,func(t *testing.T){
   var out bytes.Buffer
   if err:=inspectLedgerArgs([]string{argument},&out);err!=nil{
    t.Fatalf("help unexpectedly rejected: %v",err)
   }
   for _,required:=range []string{
    "Usage: kgaga ledger-inspect",
    "--journal-dir","--checkpoint-dir","--chain-key-file",
    "--witness-key-file","--expected-head-file",
   }{
    if !strings.Contains(out.String(),required){
     t.Fatalf("missing help text: %s",required)
    }
   }
   if strings.Contains(out.String(),"invalid or unsafe"){
    t.Fatal("help incorrectly treated as a validation error")
   }
  })
 }
}
