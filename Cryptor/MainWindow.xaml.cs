using Cryptor.Components;
using Microsoft.AspNetCore.Components.WebView;
using Microsoft.AspNetCore.Components.WebView.WindowsForms;
using System.Drawing;
using System.IO;
using System.Windows;
using System.Windows.Forms;
using System.Windows.Resources;

namespace Cryptor;

public partial class MainWindow : Window
{
    private readonly BlazorWebView blazorWebView;
    private Microsoft.Web.WebView2.Core.CoreWebView2? coreWebView2;
    private readonly ContextMenuStrip trayContextMenu;
    private readonly Icon trayAppIcon;
    private readonly Stream trayIconStream;
    private readonly NotifyIcon trayIcon;
    private WindowState lastNonMinimizedState = WindowState.Normal;

    public MainWindow()
    {
        InitializeComponent();

        StreamResourceInfo iconResource = System.Windows.Application.GetResourceStream(
            new Uri("pack://application:,,,/Resources/Cryptor.ico"))
            ?? throw new InvalidOperationException("The application tray icon resource could not be loaded.");
        trayIconStream = iconResource.Stream;
        trayAppIcon = new Icon(trayIconStream);
        trayContextMenu = new ContextMenuStrip();
        trayContextMenu.Items.Add("Open Cryptor", null, (_, _) => RestoreFromTray());
        trayContextMenu.Items.Add(new ToolStripSeparator());
        trayContextMenu.Items.Add("Exit", null, (_, _) => Close());
        trayIcon = new NotifyIcon
        {
            ContextMenuStrip = trayContextMenu,
            Icon = trayAppIcon,
            Text = "Cryptor",
            Visible = true
        };
        trayIcon.DoubleClick += (_, _) => RestoreFromTray();

        blazorWebView = new AppBlazorWebView
        {
            HostPage = "wwwroot\\index.html",
            Services = ((App)System.Windows.Application.Current).Services
        };
        blazorWebView.BlazorWebViewInitializing += (_, args) =>
        {
            args.UserDataFolder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Cryptor",
                "WebView2");
        };
        blazorWebView.BlazorWebViewInitialized += (_, _) =>
        {
            coreWebView2 = blazorWebView.WebView.CoreWebView2;
            coreWebView2.WebMessageReceived += OnWebMessageReceived;
        };
        blazorWebView.RootComponents.Add(new RootComponent("#app", typeof(Home), null));
        webViewHost.Child = blazorWebView;
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Minimized)
        {
            Hide();
            return;
        }

        lastNonMinimizedState = WindowState;
        bool isMaximized = WindowState == WindowState.Maximized;
        MaximizeGlyph.Visibility = isMaximized ? Visibility.Collapsed : Visibility.Visible;
        RestoreGlyph.Visibility = isMaximized ? Visibility.Visible : Visibility.Collapsed;
    }

    private void MinimizeWindow_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState.Minimized;

    private void RestoreFromTray()
    {
        Show();
        WindowState = lastNonMinimizedState;
        Activate();
    }

    internal void RestoreFromExternalActivation() =>
        RestoreFromTray();

    private void OnWebMessageReceived(object? sender, Microsoft.Web.WebView2.Core.CoreWebView2WebMessageReceivedEventArgs args)
    {
        // The page posts dropped File objects via postMessageWithAdditionalObjects;
        // WebView2 exposes their absolute paths only to this host handler.
        if (coreWebView2 is null || args.TryGetWebMessageAsString() != "cryptor-file-drop")
        {
            return;
        }

        var paths = new List<string>();
        foreach (object? obj in args.AdditionalObjects)
        {
            if (obj is Microsoft.Web.WebView2.Core.CoreWebView2File file && !string.IsNullOrEmpty(file.Path))
            {
                paths.Add(file.Path);
            }
        }

        string json = System.Text.Json.JsonSerializer.Serialize(paths);
        coreWebView2.PostWebMessageAsJson($"{{\"type\":\"cryptor-file-drop\",\"paths\":{json}}}");
    }

    private void ToggleMaximizeWindow_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized
            ? WindowState.Normal
            : WindowState.Maximized;

    private void CloseWindow_Click(object sender, RoutedEventArgs e) =>
        Close();

    protected override void OnClosed(EventArgs e)
    {
        trayIcon.Visible = false;
        trayIcon.Dispose();
        trayContextMenu.Dispose();
        trayAppIcon.Dispose();
        trayIconStream.Dispose();
        webViewHost.Child = null;
        blazorWebView.Dispose();
        base.OnClosed(e);
    }

    // In single-file publish mode the entry assembly is extracted to a temp
    // directory, so the default content root resolves next to the extracted
    // DLL instead of the executable. Point the file provider at wwwroot next
    // to the process exe (SensorOverlay pattern).
    private sealed class AppBlazorWebView : BlazorWebView
    {
        public override Microsoft.Extensions.FileProviders.IFileProvider CreateFileProvider(string contentRootDir)
        {
            string? applicationDirectory = Path.GetDirectoryName(Environment.ProcessPath);
            string contentRoot = applicationDirectory is null
                ? contentRootDir
                : Path.Combine(applicationDirectory, "wwwroot");
            return base.CreateFileProvider(contentRoot);
        }
    }
}