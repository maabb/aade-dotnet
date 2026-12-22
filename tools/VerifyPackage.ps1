$ErrorActionPreference = 'Stop'
$cache = $null
$originalExtensions = $env:MSBuildProjectExtensionsPath
Push-Location (Join-Path $PSScriptRoot '..')
try {
    $packages = @('Aade.Authorization.Testing', 'Aade.Authorization.Guard', 'Aade.Web.Defense')
    foreach ($package in $packages) {
        dotnet pack "src/$package" -c Release -o artifacts -warnaserror -p:NuGetAudit=true -p:NuGetAuditMode=all
        if ($LASTEXITCODE) { throw "Failed to pack $package." }
    }

    $root = (Resolve-Path -LiteralPath artifacts).Path
    if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Package verification needs a local artifacts directory.'
    }
    $name = "cache-" + [guid]::NewGuid().ToString("N")
    $cache = (New-Item -ItemType Directory -Path (Join-Path $root $name)).FullName
    # Nested MSBuild invocations must see the same NuGet assets. Leave the consumer's
    # normal obj/project.assets.json and generated imports usable after cleanup.
    $env:MSBuildProjectExtensionsPath = Join-Path $cache 'obj'
    dotnet restore tests/Package.E2E --packages "$cache/packages" --configfile tests/Package.E2E/NuGet.Config -warnaserror -p:NuGetAudit=true -p:NuGetAuditMode=all
    if ($LASTEXITCODE) { throw 'Failed to restore the isolated consumer.' }

    foreach ($package in $packages) {
        [xml]$project = Get-Content -Raw "src/$package/$package.csproj"
        $version = $project.Project.PropertyGroup.Version
        $id = $package.ToLowerInvariant()
        $packed = Get-FileHash -LiteralPath "artifacts/$package.$version.nupkg"
        $restored = Get-FileHash -LiteralPath "$cache/packages/$id/$version/$id.$version.nupkg"
        if ($packed.Hash -ne $restored.Hash) { throw "Restored $package differs from the local package." }
        Write-Output "Verified local $package $version archive in a fresh cache."
    }

    dotnet msbuild tests/Package.E2E -t:VerifyPackage -p:Configuration=Release
    if ($LASTEXITCODE) { throw 'Package verification failed.' }

    # Publish a second consumer with the guard alone and real loopback HTTP.
    $env:MSBuildProjectExtensionsPath = $null
    $smokeBuild = Join-Path $cache 'smoke'
    dotnet restore tests/Guard.Smoke --packages "$cache/packages" --configfile tests/Package.E2E/NuGet.Config "-p:ArtifactsPath=$smokeBuild" -warnaserror -p:NuGetAudit=true -p:NuGetAuditMode=all
    if ($LASTEXITCODE) { throw 'Failed to restore the smoke test.' }
    foreach ($tfm in 'net8.0','net10.0') {
        $output = Join-Path $cache "published/$tfm"
        dotnet publish tests/Guard.Smoke -c Release -f $tfm -o $output --no-restore -warnaserror "-p:ArtifactsPath=$smokeBuild"
        if ($LASTEXITCODE) { throw "Failed to publish $tfm smoke test." }
        if ((Test-Path "$output/Aade.Authorization.Testing.dll") -or (Test-Path "$output/Microsoft.AspNetCore.TestHost.dll")) {
            throw "Unexpected test dependency in $tfm smoke app."
        }
        dotnet "$output/Guard.Smoke.dll"
        if ($LASTEXITCODE) { throw "Published $tfm smoke test failed." }
    }
}
finally {
    $env:MSBuildProjectExtensionsPath = $originalExtensions
    Pop-Location
    # Clean up only this invocation's newly created directory, including after a failed restore.
    if ($cache -and (Test-Path -LiteralPath $cache)) {
        $folder = Get-Item -LiteralPath $cache
        if ($folder.Parent.FullName -ne $root -or $folder.Name -ne $name -or
            ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Unexpected package cache location. Left $cache untouched."
        }
        # Windows PowerShell 5.1 otherwise fails on deeply nested targeting pack files.
        $cleanupPath = $folder.FullName
        if ($PSVersionTable.PSEdition -eq 'Desktop') {
            if ($cleanupPath.StartsWith('\\')) {
                $cleanupPath = '\\?\UNC\' + $cleanupPath.Substring(2)
            } else {
                $cleanupPath = '\\?\' + $cleanupPath
            }
        }
        Remove-Item -LiteralPath $cleanupPath -Recurse -Force
    }
}
