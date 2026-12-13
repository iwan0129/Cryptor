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

        blazorWebView = new BlazorWebView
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
            blazorWebView.WebView.CoreWebView2.WebMessageReceived += OnWebMessageReceived;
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
        if (sender is not Microsoft.Web.WebView2.WinForms.WebView2 host ||
            args.TryGetWebMessageAsString() != "cryptor-file-drop")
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

        if (paths.Count > 0)
        {
            string json = System.Text.Json.JsonSerializer.Serialize(paths);
            host.CoreWebView2.PostWebMessageAsJson($"{{\"type\":\"cryptor-file-drop\",\"paths\":{json}}}");
        }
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
}