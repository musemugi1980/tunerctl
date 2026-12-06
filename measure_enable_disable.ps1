# Measure the X_ScheduledRecording enable/disable round-trip
# and X_GetRecordState against the tuner (default target
# 192.168.0.57). Creates the dummy schedule from
# dummy_schedule.xml, disables / enables / deletes it, and
# prints every step. Run from the tunerctl directory:
#   .\measure_enable_disable.ps1
$ErrorActionPreference = "Stop"
$target = "192.168.0.57"

function Run-Step($label, $argsList) {
    Write-Host ""
    Write-Host "=== $label ==="
    $out = & python tunerctl.py --target $target @argsList
    $out | Write-Host
    return $out
}

$create = Run-Step "create dummy" @("create-schedule", "--file",
    "dummy_schedule.xml", "--json")
if ($LASTEXITCODE -ne 0) { throw "create failed" }
$id = ($create | Out-String | ConvertFrom-Json).RecordScheduleID
Write-Host ""
Write-Host "created id: $id"

Run-Step "disable" @("disable-schedule", "--id", $id, "--json") | Out-Null
Run-Step "schedules after disable" @("schedules", "--json") | Out-Null
Run-Step "enable" @("enable-schedule", "--id", $id, "--json") | Out-Null
Run-Step "schedules after enable" @("schedules", "--json") | Out-Null
Run-Step "delete" @("delete-schedule", "--id", $id) | Out-Null
Run-Step "schedules after delete" @("schedules", "--json") | Out-Null
Run-Step "record-state" @("record-state", "--json") | Out-Null

Write-Host ""
Write-Host "done. Copy the whole output back."
