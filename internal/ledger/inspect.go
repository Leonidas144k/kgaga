package ledger

import (
 "errors"
 "io"
 "os"
 "path/filepath"
)

// InspectReadOnly verifies a quiescent journal against its separately
// authenticated local checkpoint AND a genuinely independent expected Head.
// It never creates locks, opens writable descriptors, repairs data or
// changes incident state. It rejects active and abandoned writer locks;
// only run against a stopped/offline journal.
//
// This is NOT safe concurrent snapshot isolation against privileged hostile
// filesystem writers. Rollback resistance depends on the independently
// trusted expected Head and safeguarded keys.
func InspectReadOnly(journalDir,checkpointDir string,chainKey,witnessKey Key,id StreamID,expected Head)(Head,error){
 if chainKey==(Key{}) || witnessKey==(Key{}) || chainKey==witnessKey ||
  id==(StreamID{}) || !separatedDirs(journalDir,checkpointDir) {
  return Head{},ErrInvalid
 }
 if _,err:=parseJournalHead(expected,id);err!=nil{return Head{},err}
 journalPath,err:=journalParent(journalDir)
 if err!=nil{return Head{},ErrJournal}
 checkpointPath,err:=checkpointDirectory(checkpointDir)
 if err!=nil{return Head{},ErrAnchor}

 jdir,err:=os.Lstat(journalPath)
 if err!=nil || !journalDirInfo(jdir){return Head{},ErrJournal}
 cdir,err:=os.Lstat(checkpointPath)
 if err!=nil || !journalDirInfo(cdir){return Head{},ErrAnchor}
 if err:=noWriterLock(filepath.Join(journalPath,journalLockName));err!=nil{return Head{},ErrJournalLocked}
 if err:=noWriterLock(filepath.Join(checkpointPath,checkpointLockName));err!=nil{return Head{},ErrAnchorLocked}

 checkpointBytes,err:=checkedCheckpointFile(filepath.Join(checkpointPath,checkpointFilename))
 if err!=nil{return Head{},err}
 witnessed,err:=parseCheckpoint(checkpointBytes,witnessKey,id)
 if err!=nil || witnessed!=expected{return Head{},ErrCheckpoint}

 path:=filepath.Join(journalPath,journalFilename)
 before,err:=os.Lstat(path)
 if err!=nil || !journalFile(before) || before.Size()<0 || before.Size()>maxJournalBytes{
  return Head{},ErrJournal
 }
 f,err:=os.Open(path)
 if err!=nil{return Head{},ErrJournal}
 defer f.Close()
 opened,err:=f.Stat()
 if err!=nil || !journalFile(opened) || !os.SameFile(before,opened) ||
  opened.Size()!=before.Size(){return Head{},ErrJournal}
 observed,err:=Verify(io.LimitReader(f,maxJournalBytes+1),chainKey,id)
 if err!=nil{return Head{},err}
 if observed!=expected{return Head{},ErrCheckpoint}
 after,err:=os.Lstat(path)
 fstat,statErr:=f.Stat()
 if err!=nil || statErr!=nil || !journalFile(after) || !journalFile(fstat) ||
  !os.SameFile(before,after) || !os.SameFile(before,fstat) ||
  before.Size()!=after.Size() || before.Size()!=fstat.Size() ||
  !before.ModTime().Equal(after.ModTime()) ||
  !before.ModTime().Equal(fstat.ModTime()){
  return Head{},ErrJournal
 }
 if err:=noWriterLock(filepath.Join(journalPath,journalLockName));err!=nil{return Head{},ErrJournalLocked}
 if err:=noWriterLock(filepath.Join(checkpointPath,checkpointLockName));err!=nil{return Head{},ErrAnchorLocked}
 cafter,err:=os.Lstat(checkpointPath)
 if err!=nil || !journalDirInfo(cafter) || !os.SameFile(cdir,cafter){return Head{},ErrAnchor}
 jafter,err:=os.Lstat(journalPath)
 if err!=nil || !journalDirInfo(jafter) || !os.SameFile(jdir,jafter){return Head{},ErrJournal}
 finalBytes,err:=checkedCheckpointFile(filepath.Join(checkpointPath,checkpointFilename))
 if err!=nil{return Head{},err}
 final,err:=parseCheckpoint(finalBytes,witnessKey,id)
 if err!=nil || final!=expected{return Head{},ErrCheckpoint}
 return observed,nil
}

func journalDirInfo(info os.FileInfo)bool{return journalDir(info)}

func noWriterLock(path string)error{
 _,err:=os.Lstat(path)
 if err==nil{return ErrJournalLocked}
 if !errors.Is(err,os.ErrNotExist){return ErrJournalLocked}
 return nil
}
