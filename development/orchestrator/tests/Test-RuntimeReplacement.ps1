#Requires -Version 7.2
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot '../Transaction.ps1')

$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hg-runtime-replacement-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $fixture
try{
 foreach($scenario in 'success','automatic-rollback','between-renames','foreign-backup','legacy','policy-only'){
  $dir=(New-Item -ItemType Directory -Path (Join-Path $fixture $scenario)).FullName
  $stage=(New-Item -ItemType Directory -Path (Join-Path $dir 'staged')).FullName
  $target=Join-Path $dir 'installed'
  Durable (Join-Path $stage 'entry.py') ([byte[]]@(1,2))
  $runtime=@{stage=$stage;target=$target;tree_sha256=(Get-RuntimeTreeIdentity $stage);manifest_sha256=('0'*64)}
  if($scenario -cne 'legacy'){
   $null=New-Item -ItemType Directory -Path $target
   Durable (Join-Path $target 'entry.py') ([byte[]]@(3,4))
   $runtime.backup=Join-Path $dir 'previous'
   $runtime.before_tree_sha256=Get-RuntimeTreeIdentity $target
  }
  $rows=@(foreach($i in 1..2){
   $live=Join-Path $dir "policy-$i"
   $backup=Join-Path $dir "before-$i"
   $new=Join-Path $dir "new-$i"
   Durable $live ([byte[]]@($i))
   Durable $backup ([byte[]]@($i))
   Durable $new ([byte[]]@($i,3))
   @{Target=$live;Before=(Hash $backup);After=(Hash $new);Backup=$backup;New=$new;Acl=(Get-Acl -LiteralPath $live).Sddl}
  })
  $journal=Join-Path $dir 'journal.json'
  $anchor={param($path,$digest) if((Hash $path) -cne $digest){throw 'Journal differs'}}
  if($scenario -ceq 'policy-only'){
   $beforeRuntime=Get-RuntimeTreeIdentity $target
   Apply-Rows $rows $dir {} -anchor $anchor
   if((Hash $rows[1].Target) -cne $rows[1].After){throw 'Policy was not published'}
   Restore-RuntimeTransaction $journal (Hash $journal) $null $rows $dir {}
   Assert-Rows $rows $true
   if((Get-RuntimeTreeIdentity $target) -cne $beforeRuntime){throw 'Runtime changed during policy rebind'}
   continue
  }
  if($scenario -ceq 'between-renames'){
   try{
    Apply-Rows $rows $dir {} -runtime $runtime -anchor {throw 'Stop before first rename'}
    throw 'Expected a stopped Apply'
   }catch{if($_.Exception.Message -cne 'Stop before first rename'){throw}}
   [IO.Directory]::Move($target,$runtime.backup)
   if((Get-RuntimeTransactionState $runtime) -cne 'between-renames'){throw 'Interruption misclassified'}
  }elseif($scenario -ceq 'automatic-rollback'){
   try{
    Apply-Rows $rows $dir {throw 'Verification failed'} -runtime $runtime -anchor $anchor
    throw 'Expected a failed Apply'
   }catch{if($_.Exception.Message -cne 'Verification failed'){throw}}
   Assert-Rows $rows $true
   Assert-RuntimeTransaction $runtime $true
  }else{
   Apply-Rows $rows $dir {Assert-RuntimeTransaction $runtime $false} -runtime $runtime -anchor $anchor
   if((Hash $rows[1].Target) -cne $rows[1].After){throw 'Policy not installed'}
  }
  if($scenario -ceq 'foreign-backup'){
   Durable (Join-Path $runtime.backup 'foreign') ([byte[]]@(5))
   try{
    Restore-RuntimeTransaction $journal (Hash $journal) $runtime $rows $dir {}
    throw 'Expected foreign backup rejection'
   }catch{if($_.Exception.Message -cne 'Runtime tree differs from journal'){throw}}
   if((Hash $rows[1].Target) -cne $rows[1].After){throw 'Policy changed before rejecting backup'}
   continue
  }
  Restore-RuntimeTransaction $journal (Hash $journal) $runtime $rows $dir {}
  Assert-RuntimeTransaction $runtime $true
  Assert-Rows $rows $true
 }
 'PASS: six isolated migration transaction scenarios'
}finally{
 if([IO.Path]::GetDirectoryName($fixture) -ieq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()) -and
    [IO.Path]::GetFileName($fixture) -cmatch '^hg-runtime-replacement-[a-f0-9]{32}$'){
  [IO.Directory]::Delete($fixture,$true)
 }
}
