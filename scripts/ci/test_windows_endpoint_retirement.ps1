param([Parameter(Mandatory)][string]$Target)

$tests = cargo test --locked --target $Target -p astrid-kernel --lib storage_mount::endpoint_retirement::tests -- --list
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
foreach ($name in @("waits_for_the_endpoint_owner_to_close", "live_endpoint_times_out_without_removing_the_endpoint", "cleanup_without_kernel_preserves_manifest_until_pipe_retires")) {
  $test = "storage_mount::endpoint_retirement::tests::$name"
  if ($tests -notcontains "${test}: test") { throw "Missing Windows endpoint retirement test: $test" }
  cargo test --locked --target $Target -p astrid-kernel --lib $test -- --exact
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
