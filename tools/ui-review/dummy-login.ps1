# Dummy login window for auto-type tests (docs/testing.md).
# Two text boxes (user, password). Enter submits: the values are written to -Out as
# "user<TAB>password" (UTF-8) and the window closes. Closes itself after -TimeoutSec.
param([Parameter(Mandatory = $true)][string]$Out, [int]$TimeoutSec = 60)

Add-Type -AssemblyName System.Windows.Forms
$form = New-Object System.Windows.Forms.Form
$form.Text = "KW Dummy Login"
$form.Width = 360; $form.Height = 180
$form.StartPosition = "CenterScreen"
$form.TopMost = $true

$user = New-Object System.Windows.Forms.TextBox
$user.Left = 20; $user.Top = 20; $user.Width = 300
$pass = New-Object System.Windows.Forms.TextBox
$pass.Left = 20; $pass.Top = 55; $pass.Width = 300; $pass.UseSystemPasswordChar = $true
$ok = New-Object System.Windows.Forms.Button
$ok.Text = "OK"; $ok.Left = 20; $ok.Top = 90
$ok.Add_Click({
    [System.IO.File]::WriteAllText($Out, $user.Text + "`t" + $pass.Text, [System.Text.Encoding]::UTF8)
    $form.Close()
})
$form.AcceptButton = $ok
$form.Controls.AddRange(@($user, $pass, $ok))

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = $TimeoutSec * 1000
$timer.Add_Tick({ $form.Close() })
$timer.Start()

$form.Add_Shown({ $form.Activate(); $user.Focus() })
[void]$form.ShowDialog()
