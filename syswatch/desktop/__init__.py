"""Native SYSWATCH window: the dashboard in its own app window, with no browser needed.

The window library (pywebview) is imported only here, so the monitoring runtime stays
stdlib-only. It uses WebView2 on Windows and WKWebView on macOS.
"""
