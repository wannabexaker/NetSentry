# The look of NetSentry's windows on a PC: the dashboard's colours and shield, dark, sharp
# on every screen scale. tools/anydesk-reporter and tools/backup-key fill it with pages, of
# which one is shown at a time. WPF is part of Windows: nothing is loaded from anywhere.
# Keep this file ASCII-only.

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

# The same values as static/app.css of the dashboard.
$WnLook = @'
  <Window.Resources>
    <SolidColorBrush x:Key="Bg" Color="#0b1220"/>
    <SolidColorBrush x:Key="Field" Color="#131c31"/>
    <SolidColorBrush x:Key="Raised" Color="#1b2740"/>
    <SolidColorBrush x:Key="Line" Color="#34435f"/>
    <SolidColorBrush x:Key="Text" Color="#f1f5f9"/>
    <SolidColorBrush x:Key="Muted" Color="#94a3b8"/>
    <SolidColorBrush x:Key="Green" Color="#22c55e"/>
    <SolidColorBrush x:Key="Warn" Color="#f59e0b"/>
    <SolidColorBrush x:Key="OnGreen" Color="#04130a"/>
    <Geometry x:Key="Shield">M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z</Geometry>
    <Geometry x:Key="Check">M9 12l2 2 4-4</Geometry>

    <Style x:Key="Title" TargetType="TextBlock">
      <Setter Property="FontSize" Value="23"/><Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Foreground" Value="{StaticResource Text}"/>
    </Style>
    <Style x:Key="Body" TargetType="TextBlock">
      <Setter Property="FontSize" Value="14"/><Setter Property="LineHeight" Value="21"/>
      <Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Foreground" Value="{StaticResource Muted}"/>
    </Style>
    <Style x:Key="Label" TargetType="TextBlock" BasedOn="{StaticResource Body}">
      <Setter Property="FontSize" Value="13"/><Setter Property="Margin" Value="0,0,0,6"/>
    </Style>

    <Style x:Key="Focus"><Setter Property="Control.Template"><Setter.Value><ControlTemplate>
      <Border BorderBrush="#f1f5f9" BorderThickness="2" CornerRadius="11" Margin="-3"/>
    </ControlTemplate></Setter.Value></Setter></Style>

    <Style TargetType="TextBox">
      <Setter Property="Background" Value="{StaticResource Field}"/><Setter Property="Foreground" Value="{StaticResource Text}"/>
      <Setter Property="CaretBrush" Value="{StaticResource Green}"/><Setter Property="SelectionBrush" Value="{StaticResource Green}"/>
      <Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="FontSize" Value="15"/>
      <Setter Property="Height" Value="42"/><Setter Property="Padding" Value="11,0"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="TextBox">
        <Border x:Name="b" CornerRadius="8" BorderThickness="1.5" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}">
          <Grid>
            <TextBlock x:Name="hint" Text="{TemplateBinding Tag}" Foreground="#4a5a78" Visibility="Collapsed" IsHitTestVisible="False"
                       VerticalAlignment="Center" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" Margin="{TemplateBinding Padding}"/>
            <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
          </Grid>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="Text" Value=""><Setter TargetName="hint" Property="Visibility" Value="Visible"/></Trigger>
          <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{StaticResource Green}"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.55"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <Style TargetType="PasswordBox">
      <Setter Property="Background" Value="{StaticResource Field}"/><Setter Property="Foreground" Value="{StaticResource Text}"/>
      <Setter Property="CaretBrush" Value="{StaticResource Green}"/><Setter Property="SelectionBrush" Value="{StaticResource Green}"/>
      <Setter Property="BorderBrush" Value="{StaticResource Line}"/><Setter Property="FontSize" Value="15"/>
      <Setter Property="Height" Value="42"/><Setter Property="Padding" Value="11,0"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="PasswordBox">
        <Border x:Name="b" CornerRadius="8" BorderThickness="1.5" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}">
          <ScrollViewer x:Name="PART_ContentHost" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{StaticResource Green}"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>

    <Style x:Key="Main" TargetType="Button">
      <Setter Property="Background" Value="{StaticResource Green}"/><Setter Property="Foreground" Value="{StaticResource OnGreen}"/>
      <Setter Property="FontSize" Value="15"/><Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Height" Value="44"/><Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{StaticResource Focus}"/>
      <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="Button">
        <Border x:Name="b" CornerRadius="9" Background="{TemplateBinding Background}">
          <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
        </Border>
        <ControlTemplate.Triggers>
          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.88"/></Trigger>
          <Trigger Property="IsPressed" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.75"/></Trigger>
          <Trigger Property="IsEnabled" Value="False"><Setter TargetName="b" Property="Opacity" Value="0.4"/></Trigger>
        </ControlTemplate.Triggers>
      </ControlTemplate></Setter.Value></Setter>
    </Style>
    <Style x:Key="Second" TargetType="Button" BasedOn="{StaticResource Main}">
      <Setter Property="Background" Value="{StaticResource Raised}"/><Setter Property="Foreground" Value="{StaticResource Text}"/>
      <Setter Property="FontWeight" Value="Normal"/>
    </Style>
    <Style x:Key="Link" TargetType="Button" BasedOn="{StaticResource Main}">
      <Setter Property="Background" Value="Transparent"/><Setter Property="Foreground" Value="{StaticResource Green}"/>
      <Setter Property="FontWeight" Value="Normal"/><Setter Property="FontSize" Value="13"/><Setter Property="Height" Value="26"/>
    </Style>

    <Style x:Key="Wait" TargetType="ProgressBar">
      <Setter Property="Height" Value="3"/><Setter Property="IsIndeterminate" Value="True"/>
      <Setter Property="Foreground" Value="{StaticResource Green}"/><Setter Property="Background" Value="{StaticResource Raised}"/>
      <Setter Property="BorderThickness" Value="0"/>
    </Style>
  </Window.Resources>
'@

# A line with a small green check.
function Get-WnPoint([string]$text) {
    return '<DockPanel Margin="0,0,0,10"><Viewbox Width="18" Height="18" Margin="0,2,10,0" VerticalAlignment="Top"><Canvas Width="24" Height="24">' +
           '<Path Data="M5 12l5 5 9-10" Stroke="{StaticResource Green}" StrokeThickness="2.6" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/></Canvas></Viewbox>' +
           "<TextBlock Style=`"{StaticResource Body}`" Foreground=`"{StaticResource Text}`" Text=`"$([Security.SecurityElement]::Escape($text))`"/></DockPanel>"
}

# The round sign on top of a result: 'Green' with a check, or 'Warn' with an exclamation mark.
function Get-WnSign([string]$colour) {
    $path = $(if ($colour -eq 'Green') { 'M7 12.5l3.5 3.5 7-8' } else { 'M12 6.5v7 M12 17.3v.2' })
    return '<Grid Width="60" Height="60" HorizontalAlignment="Left" Margin="0,0,0,18">' +
           "<Ellipse Fill=`"{StaticResource $colour}`" Opacity=`"0.16`"/><Viewbox Margin=`"12`"><Canvas Width=`"24`" Height=`"24`">" +
           "<Path Data=`"$path`" Stroke=`"{StaticResource $colour}`" StrokeThickness=`"2.4`" StrokeStartLineCap=`"Round`" StrokeEndLineCap=`"Round`" StrokeLineJoin=`"Round`"/>" +
           '</Canvas></Viewbox></Grid>'
}

# The window around $pages (XAML: elements named Page...). Returns a table with the window as
# Form and every named element under its name. Closing is asked of $ui.MayClose.
function New-WnWindow([string]$title, [string]$pages) {
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="$title" Width="476" SizeToContent="Height" WindowStartupLocation="CenterScreen" ResizeMode="CanMinimize"
        WindowStyle="None" AllowsTransparency="True" Background="Transparent" FontFamily="Segoe UI" UseLayoutRounding="True"
        TextOptions.TextFormattingMode="Display">
$WnLook
  <Border CornerRadius="14" Margin="18" Background="{StaticResource Bg}" BorderBrush="#23304b" BorderThickness="1">
    <Border.Effect><DropShadowEffect BlurRadius="22" ShadowDepth="4" Opacity="0.5" Color="#000000"/></Border.Effect>
    <StackPanel>
      <Grid x:Name="Header" Background="Transparent" Height="58">
        <StackPanel Orientation="Horizontal" Margin="24,0,0,0" VerticalAlignment="Center">
          <Viewbox Width="24" Height="24"><Canvas Width="24" Height="24">
            <Path Data="{StaticResource Shield}" Stroke="{StaticResource Green}" StrokeThickness="2" StrokeLineJoin="Round" Fill="#1f22c55e"/>
            <Path Data="{StaticResource Check}" Stroke="{StaticResource Green}" StrokeThickness="2" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
          </Canvas></Viewbox>
          <TextBlock Text="NetSentry" FontSize="15" FontWeight="SemiBold" Foreground="{StaticResource Text}" Margin="10,0,0,0" VerticalAlignment="Center"/>
        </StackPanel>
        <Button x:Name="CloseX" Style="{StaticResource Link}" Foreground="{StaticResource Muted}" Width="36" Height="36" HorizontalAlignment="Right"
                Margin="0,0,14,0" IsTabStop="False" AutomationProperties.Name="Close">
          <Path Data="M0,0 L10,10 M10,0 L0,10" Stroke="{StaticResource Muted}" StrokeThickness="1.5"/>
        </Button>
      </Grid>
      <Grid Margin="24,8,24,26">
$pages
      </Grid>
    </StackPanel>
  </Border>
</Window>
"@
    $form = [Windows.Markup.XamlReader]::Parse($xaml)
    $ui = @{ Form = $form; MayClose = $true; Finished = $false }
    foreach ($name in [regex]::Matches($xaml, 'x:Name="([A-Z][A-Za-z]+)"')) { $ui[$name.Groups[1].Value] = $form.FindName($name.Groups[1].Value) }
    $form.Icon = New-WnIcon
    $form.Tag = $ui                                          # handlers find it again through this
    $ui.Header.Add_MouseLeftButtonDown({ param($sender, $e) [Windows.Window]::GetWindow($sender).DragMove() })
    $ui.CloseX.Add_Click({ param($sender, $e) [Windows.Window]::GetWindow($sender).Close() })
    $form.Add_Closing({ param($sender, $e) if (-not $sender.Tag.MayClose) { $e.Cancel = $true } })
    return $ui
}

# The shield for the taskbar.
function New-WnIcon {
    $green = New-Object Windows.Media.SolidColorBrush ([Windows.Media.Color]::FromRgb(0x22, 0xc5, 0x5e))
    $dark = New-Object Windows.Media.SolidColorBrush ([Windows.Media.Color]::FromRgb(0x0b, 0x12, 0x20))
    $pen = New-Object Windows.Media.Pen($green, 2); $pen.LineJoin = 'Round'; $pen.StartLineCap = 'Round'; $pen.EndLineCap = 'Round'
    $visual = New-Object Windows.Media.DrawingVisual
    $draw = $visual.RenderOpen()
    $draw.PushTransform((New-Object Windows.Media.ScaleTransform((64 / 24), (64 / 24))))
    $draw.DrawGeometry($dark, $pen, [Windows.Media.Geometry]::Parse('M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'))
    $draw.DrawGeometry($null, $pen, [Windows.Media.Geometry]::Parse('M9 12l2 2 4-4'))
    $draw.Close()
    $image = New-Object Windows.Media.Imaging.RenderTargetBitmap(64, 64, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
    $image.Render($visual)
    return $image
}

# Shows one page. It fades in unless Windows is set to show no animations.
function Show-WnPage($ui, [string]$name) {
    foreach ($key in @($ui.Keys | Where-Object { $_ -like 'Page*' })) { $ui[$key].Visibility = $(if ($key -eq $name) { 'Visible' } else { 'Collapsed' }) }
    if ([Windows.SystemParameters]::ClientAreaAnimation) {
        $fade = New-Object Windows.Media.Animation.DoubleAnimation(0, 1, (New-Object Windows.Duration ([TimeSpan]::FromMilliseconds(180))))
        $ui[$name].BeginAnimation([Windows.UIElement]::OpacityProperty, $fade)
    }
    Update-WnWindow $ui
}

# Draws what was changed before something that takes a moment.
function Update-WnWindow($ui) { $ui.Form.Dispatcher.Invoke([Action] { }, [Windows.Threading.DispatcherPriority]::Background) }

function Set-WnVisible($element, [bool]$visible) { $element.Visibility = $(if ($visible) { 'Visible' } else { 'Collapsed' }) }

# One page with a sign, a title, a text and a button that closes.
function Show-WnMessage([string]$windowTitle, [string]$colour, [string]$title, [string]$text) {
    $ui = New-WnWindow $windowTitle ('<StackPanel x:Name="PageOnly">' + (Get-WnSign $colour) +
        '<TextBlock x:Name="Title" Style="{StaticResource Title}"/><TextBlock x:Name="Text" Style="{StaticResource Body}" Margin="0,10,0,24"/>' +
        '<Button x:Name="Close" Style="{StaticResource Second}" Content="Close" IsDefault="True" IsCancel="True"/></StackPanel>')
    $ui.Title.Text = $title; $ui.Text.Text = $text
    $ui.Close.Add_Click({ param($sender, $e) [Windows.Window]::GetWindow($sender).Close() })
    [void]$ui.Form.ShowDialog()
}
