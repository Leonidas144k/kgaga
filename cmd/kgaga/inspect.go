package main

import (
 "bytes"
 "encoding/hex"
 "encoding/json"
 "errors"
 "flag"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "strings"

 "github.com/Leonidas144k/kgaga/internal/ledger"
)

var errInspectInput=errors.New("invalid or unsafe Ledger inspection input")

// No private key or expected checkpoint is accepted directly on the command
// line, where shell histories and process listings could expose it.
func readPrivateInspectionFile(path string,max int)([]byte,error){
 if path=="" || max<1{return nil,errInspectInput}
 before,err:=os.Lstat(path)
 if err!=nil || !before.Mode().IsRegular() || before.Mode().Perm()!=0600 ||
  before.Size()<1 || before.Size()>int64(max){return nil,errInspectInput}
 f,err:=os.Open(path)
 if err!=nil{return nil,errInspectInput}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil || !os.SameFile(before,opened) ||
  !opened.Mode().IsRegular() || opened.Mode().Perm()!=0600 ||
  opened.Size()!=before.Size(){return nil,errInspectInput}
 raw,err:=io.ReadAll(io.LimitReader(f,int64(max)+1))
 if err!=nil || len(raw)==0 || len(raw)>max{return nil,errInspectInput}
 after,err:=os.Lstat(path)
 if err!=nil || !os.SameFile(before,after) ||
  after.Size()!=before.Size() || !after.ModTime().Equal(before.ModTime()){
  return nil,errInspectInput
 }
 return raw,nil
}
func readInspectionKey(path string)(ledger.Key,error){
 var key ledger.Key
 data,err:=readPrivateInspectionFile(path,65)
 if err!=nil{return key,err}
 defer clear(data)
 if len(data)==65 && data[64]=='\n'{data=data[:64]}
 if len(data)!=64{return key,errInspectInput}
 decoded,err:=hex.DecodeString(string(data))
 if err!=nil || len(decoded)!=32 || hex.EncodeToString(decoded)!=string(data){return key,errInspectInput}
 copy(key[:],decoded)
 if key==(ledger.Key{}){clear(key[:]);return ledger.Key{},errInspectInput}
 return key,nil
}

func readExpectedHead(path string)(ledger.Head,ledger.StreamID,error){
 var id ledger.StreamID
 raw,err:=readPrivateInspectionFile(path,512)
 if err!=nil{return ledger.Head{},id,err}
 if raw[len(raw)-1]=='\n'{raw=raw[:len(raw)-1]}
 var h ledger.Head
 if json.Unmarshal(raw,&h)!=nil{return ledger.Head{},id,errInspectInput}
 canonical,err:=json.Marshal(h)
 if err!=nil || !bytes.Equal(raw,canonical){return ledger.Head{},id,errInspectInput}
 bytesID,err:=hex.DecodeString(h.StreamID)
 if err!=nil || len(bytesID)!=16 || hex.EncodeToString(bytesID)!=h.StreamID{return ledger.Head{},id,errInspectInput}
 copy(id[:],bytesID)
 if id==(ledger.StreamID{}){return ledger.Head{},id,errInspectInput}
 return h,id,nil
}
func disjointInputDirs(journalDir,checkpointDir,chainKeyFile,witnessKeyFile,expectedHeadFile string)bool{
 abs:=make([]string,5)
 for i,p:=range []string{journalDir,checkpointDir,chainKeyFile,witnessKeyFile,expectedHeadFile}{
  if p==""{return false}
  a,err:=filepath.Abs(p)
  if err!=nil{return false}
  abs[i]=filepath.Clean(a)
 }
 // Inputs must not sit inside either mutable store; do not treat a
 // locally stored expected Head as an independently trusted witness.
 for _,file:=range abs[2:] {
  for _,dir:=range abs[:2] {
   rel,err:=filepath.Rel(dir,file)
   if err!=nil || rel=="." || (rel!=".." && !strings.HasPrefix(rel,".."+string(os.PathSeparator))){
    return false
   }
  }
 }
 return abs[2]!=abs[3] && abs[2]!=abs[4] && abs[3]!=abs[4]
}

type inspectOutput struct{
 Status string `json:"status"`
 StreamID string `json:"stream_id"`
 Sequence uint64 `json:"sequence"`
 CheckpointMatch bool `json:"checkpoint_match"`
 ReadOnly bool `json:"read_only"`
}

// Help is a read-only informational request and does not require any
// Ledger files, keys, or trusted expected Head.
func printLedgerInspectHelp(out io.Writer,fs *flag.FlagSet)error{
 if _,err:=fmt.Fprintln(out,"Usage: kgaga ledger-inspect [flags]");err!=nil{return err}
 if _,err:=fmt.Fprintln(out,"Verify a stopped, offline Ledger against independently supplied trust files.");err!=nil{return err}
 if _,err:=fmt.Fprintln(out,"All five flags are required for actual inspection:");err!=nil{return err}
 var writeErr error
 fs.VisitAll(func(f *flag.Flag){
  if writeErr!=nil{return}
  _,writeErr=fmt.Fprintf(out,"  --%s\n      %s\n",f.Name,f.Usage)
 })
 return writeErr
}

func inspectLedgerArgs(args []string,out io.Writer)error {
 if out==nil{return errInspectInput}
 fs:=flag.NewFlagSet("ledger-inspect",flag.ContinueOnError)
 fs.SetOutput(io.Discard)
 journalDir:=fs.String("journal-dir","","Existing offline journal directory")
 checkpointDir:=fs.String("checkpoint-dir","","Existing separate checkpoint directory")
 chainFile:=fs.String("chain-key-file","","Protected HMAC chain key file (lowercase hex)")
 witnessFile:=fs.String("witness-key-file","","Protected witness HMAC key file (lowercase hex)")
 headFile:=fs.String("expected-head-file","","Independent, protected canonical JSON expected Head")
 if err:=fs.Parse(args);err!=nil {
  if errors.Is(err,flag.ErrHelp){return printLedgerInspectHelp(out,fs)}
  return errInspectInput
 }
 if fs.NArg()!=0{return errInspectInput}
 if !disjointInputDirs(*journalDir,*checkpointDir,*chainFile,*witnessFile,*headFile){return errInspectInput}
 chain,err:=readInspectionKey(*chainFile)
 if err!=nil{return errInspectInput}
 defer clear(chain[:])
 witness,err:=readInspectionKey(*witnessFile)
 if err!=nil{return errInspectInput}
 defer clear(witness[:])
 expected,id,err:=readExpectedHead(*headFile)
 if err!=nil{return errInspectInput}
 verified,err:=ledger.InspectReadOnly(*journalDir,*checkpointDir,chain,witness,id,expected)
 if err!=nil{return fmt.Errorf("Ledger offline inspection failed: %w",err)}
 return json.NewEncoder(out).Encode(inspectOutput{
  Status:"verified",StreamID:verified.StreamID,Sequence:verified.Sequence,
  CheckpointMatch:true,ReadOnly:true,
 })
}
