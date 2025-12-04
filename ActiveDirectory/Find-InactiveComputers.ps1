# Requires -Modules ActiveDirectory

<#
.SYNOPSIS
    Identifies and optionally processes inactive computer accounts in Active Directory
    based on the determined Tombstone Lifetime (TSL).

.DESCRIPTION
    This script first checks for an explicitly defined Active Directory Tombstone Lifetime (TSL).
    If not found, it determines the TSL based on the forest creation date (60 or 180 days).
    It then calculates a cutoff date and searches for computer accounts that have not
    logged on since that date.

    Inactive computers can optionally be disabled, moved to a specified OU, or both.

.PARAMETER WhatIf
    Performs a dry run, showing what actions would be taken without making any changes.

.PARAMETER DisableInactiveComputers
    If specified, identified inactive computer accounts will be disabled.

.PARAMETER MoveInactiveComputers
    If specified, identified inactive computer accounts will be moved to the OU
    specified by the $TargetOU parameter.

.PARAMETER TargetOU
    The Distinguished Name (DN) of the Organizational Unit (OU) where inactive
    computers should be moved. Required if -MoveInactiveComputers is used.
    Example: "OU=Disabled Computers,DC=yourdomain,DC=com"

.EXAMPLE
    .\Find-InactiveComputers.ps1 -WhatIf
    Description: Performs a dry run to list inactive computers without making changes.

.EXAMPLE
    .\Find-InactiveComputers.ps1 -DisableInactiveComputers -WhatIf
    Description: Shows which computers would be disabled.

.EXAMPLE
    .\Find-InactiveComputers.ps1 -MoveInactiveComputers -TargetOU "OU=InactiveComputers,DC=contoso,DC=com" -WhatIf
    Description: Shows which computers would be moved to the specified OU.

.EXAMPLE
    .\Find-InactiveComputers.ps1 -DisableInactiveComputers -MoveInactiveComputers -TargetOU "OU=Cleanup,DC=contoso,DC=com"
    Description: Disables and moves inactive computers to the "Cleanup" OU.
#>
param(
    [switch]$WhatIf,
    [switch]$DisableInactiveComputers,
    [switch]$MoveInactiveComputers,
    [string]$TargetOU
)

Write-Host "--- Starting Inactive Computer Cleanup Script ---" -ForegroundColor Cyan

#region Determine Tombstone Lifetime (TSL)

$TombstoneLifetimeDays = $null
$DomainRootDN = (Get-ADRootDSE).defaultNamingContext
$ConfigurationDN = "CN=Configuration,$($DomainRootDN)"

Write-Host "`n1. Determining Active Directory Tombstone Lifetime (TSL)..." -ForegroundColor Yellow

try {
    # Attempt to get explicitly set tombstoneLifetime
    $DirectoryServiceObject = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$($ConfigurationDN)" -Properties "tombstoneLifetime" -ErrorAction Stop
    $TombstoneLifetimeDays = $DirectoryServiceObject.tombstoneLifetime

    if ($TombstoneLifetimeDays -eq $null) {
        Write-Host "   'tombstoneLifetime' attribute not explicitly set. Inferring from forest creation date." -ForegroundColor Yellow

        # Get the creation date of the Partitions container (good proxy for forest creation)
        $PartitionsDN = (Get-ADForest).PartitionsContainer
        $ForestCreationDate = (Get-ADObject -Identity $PartitionsDN -Properties whenCreated).whenCreated

        Write-Host "   Active Directory Forest created on: $($ForestCreationDate.ToShortDateString())"

        # Determine default TSL based on creation date
        # If created on or after WS2003 SP1/SP2 (generally anything from 2004 onwards), it's 180 days.
        # This date check is a good approximation.
        if ($ForestCreationDate.Year -ge 2004) { # Simple check, refine if you need exact SP1/SP2 release dates
            $TombstoneLifetimeDays = 180
            Write-Host "   Assumed default TSL: 180 days (Forest created 2004 or later)." -ForegroundColor Green
        } else {
            $TombstoneLifetimeDays = 60
            Write-Host "   Assumed default TSL: 60 days (Forest created before 2004, e.g., Windows 2000/2003 RTM)." -ForegroundColor Green
        }
    } else {
        Write-Host "   Explicitly defined Tombstone Lifetime: $($TombstoneLifetimeDays) days." -ForegroundColor Green
    }
}
catch {
    Write-Error "Failed to determine Tombstone Lifetime: $($_.Exception.Message)"
    exit 1
}

if (-not $TombstoneLifetimeDays) {
    Write-Error "Could not determine Tombstone Lifetime. Exiting."
    exit 1
}

#endregion

#region Validate Parameters

if ($MoveInactiveComputers -and -not $TargetOU) {
    Write-Error "Error: If -MoveInactiveComputers is specified, you must provide a -TargetOU."
    exit 1
}

if ($TargetOU) {
    try {
        $TargetOUObject = Get-ADOrganizationalUnit -Identity $TargetOU -ErrorAction Stop
        Write-Host "   Target OU '$TargetOU' confirmed to exist." -ForegroundColor Green
    }
    catch {
        Write-Error "Error: The specified Target OU '$TargetOU' does not exist or is not an OU. Please check the DN."
        exit 1
    }
}
#endregion

#region Calculate Cutoff Date

Write-Host "`n2. Calculating Inactivity Cutoff Date..." -ForegroundColor Yellow

# Use a buffer period to avoid catching recently logged off computers
# A common practice is to use TSL + a few days, or just TSL as a strict minimum.
# For this script, we'll use TSL as the strict minimum for "inactive".
$CutoffDate = (Get-Date).AddDays(-$TombstoneLifetimeDays)

Write-Host "   Computers that have not logged on since $($CutoffDate.ToShortDateString()) will be considered inactive." -ForegroundColor Green

#endregion

#region Find Inactive Computers

Write-Host "`n3. Searching for inactive computer accounts..." -ForegroundColor Yellow

# Retrieve computer accounts
# Using lastLogonTimestamp is more efficient as it's replicated, but less accurate (up to 14 days delay).
# The Active Directory module automatically converts 'lastLogonTimestamp' to a 'LastLogonDate' (DateTime) property.

$InactiveComputers = @()

try {
    # Filter for objects that are computers AND have a lastLogonTimestamp attribute AND are not disabled (if we are disabling them)
    # We also exclude disabled accounts if we are targeting active accounts for disable/move.
    # If the TSL is the threshold, we likely want to catch ones that are currently enabled but old.
    $ADComputerParams = @{
        # We need to use the FileTimeUtc in the filter, as LastLogonDate is a client-side conversion
        Filter     = "ObjectClass -eq 'computer' -and lastLogonTimestamp -lt '$($CutoffDate.ToFileTimeUtc())'"
        Properties = "Name", "lastLogonTimestamp", "Enabled", "DistinguishedName", "Description", "LastLogonDate"
        ResultSetSize = $null # Get all results
    }

    # Add Enabled filter if we're doing an action that implies we want to modify currently active ones
    if ($DisableInactiveComputers -or $MoveInactiveComputers) {
        $ADComputerParams.Filter = "ObjectClass -eq 'computer' -and Enabled -eq 'True' -and lastLogonTimestamp -lt '$($CutoffDate.ToFileTimeUtc())'"
    }

    $AllComputers = Get-ADComputer @ADComputerParams -ErrorAction Stop

    # Filter based on the LastLogonDate property (which is already a DateTime)
    $InactiveComputers = $AllComputers | Where-Object { $_.LastLogonDate -lt $CutoffDate }

    Write-Host "   Found $($InactiveComputers.Count) potential inactive computer accounts." -ForegroundColor Green

}
catch {
    Write-Error "Failed to retrieve computer accounts: $($_.Exception.Message)"
    exit 1
}

#endregion

#region Process Inactive Computers

if ($InactiveComputers.Count -eq 0) {
    Write-Host "`nNo inactive computer accounts found based on the criteria. Exiting." -ForegroundColor Green
    exit 0
}

Write-Host "`n4. Processing Inactive Computers..." -ForegroundColor Yellow

foreach ($Computer in $InactiveComputers) {
    # Directly use the LastLogonDate property provided by the AD module
    $LogMessage = "Processing computer: $($Computer.Name) (Last Logon: $($Computer.LastLogonDate.ToShortDateString()))"

    if ($WhatIf) {
        Write-Host "   WHAT IF: $LogMessage" -ForegroundColor DarkGray
        if ($DisableInactiveComputers) { Write-Host "      WHAT IF: Would disable $($Computer.Name)." -ForegroundColor DarkGray }
        if ($MoveInactiveComputers) {
            # Extract original OU for WhatIf
            $originalOU = ($Computer.DistinguishedName -split ',', 2)[1]
            Write-Host "      WHAT IF: Would move $($Computer.Name) from $originalOU to $TargetOU." -ForegroundColor DarkGray
        }
        continue # Skip actual operations in WhatIf mode
    }

    Write-Host "   $LogMessage" -ForegroundColor White

    $ActionTaken = $false

    # Disable Computer
    if ($DisableInactiveComputers) {
        try {
            Set-ADComputer -Identity $Computer.DistinguishedName -Enabled $false -ErrorAction Stop
            Write-Host "      Successfully disabled $($Computer.Name)." -ForegroundColor Green
            $ActionTaken = $true
        }
        catch {
            Write-Warning "      Failed to disable $($Computer.Name): $($_.Exception.Message)"
        }
    }

    # Move Computer
    if ($MoveInactiveComputers) {
        # --- NEW CODE FOR LOGGING ORIGINAL OU ---
        try {
            # Extract the parent OU from the current DistinguishedName
            # Example: "CN=MyPC,OU=Workstations,DC=domain,DC=com" -> "OU=Workstations,DC=domain,DC=com"
            $originalOU = ($Computer.DistinguishedName -split ',', 2)[1]

            Move-ADObject -Identity $Computer.DistinguishedName -TargetPath $TargetOU -ErrorAction Stop
            Write-Host "      Successfully moved $($Computer.Name) from $originalOU to $($TargetOU)." -ForegroundColor Green
            $ActionTaken = $true
        }
        catch {
            Write-Warning "      Failed to move $($Computer.Name): $($_.Exception.Message)"
        }
    }

    if (-not $ActionTaken) {
        Write-Host "      No action specified for $($Computer.Name) (or action failed)." -ForegroundColor Yellow
    }
}

#endregion

Write-Host "`n--- Script Finished ---" -ForegroundColor Cyan
