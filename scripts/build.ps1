param([switch]$clean)

$buildArgs = @('--build', 'build')
if ($clean) {
    $buildArgs += '--clean-first'
}

& cmake -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -S . -B build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& cmake @buildArgs
exit $LASTEXITCODE
