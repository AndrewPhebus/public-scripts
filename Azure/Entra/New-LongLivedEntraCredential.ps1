$appid = "YOUR APP ID"
$startDate = Get-Date$endDate = $startDate.AddYears(100)
$appcred = New-AzADAppCredential -ApplicationId $appid -StartDate $startDate -EndDate $endDate 
$secret = $appcred.secret
$secret
