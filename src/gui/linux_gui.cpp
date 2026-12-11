/*
  unlocker-gui -- Linux Desktop GUI
  Uses native GTK3 + WebKit2GTK when available at build time (UNLOCKER_HAS_GTK_WEBKIT),
  otherwise runs the sleek embedded zero-dependency localhost Web UI.
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#if defined(__linux__)

#include "../../unlocker.hpp"
#include "web_ui.hpp"

#include <string>

#if defined(UNLOCKER_HAS_GTK_WEBKIT)
#include <gtk/gtk.h>
#include <webkit2/webkit2.h>
#include <thread>

namespace {

static std::string EscapeJs(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 32);
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '\'': out += "\\'";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            default:   out.push_back(c); break;
        }
    }
    return out;
}

struct EvalCtx {
    WebKitWebView* webView;
    std::string js;
};

static gboolean RunJsOnMain(gpointer data) {
    auto* ctx = static_cast<EvalCtx*>(data);
    webkit_web_view_run_javascript(ctx->webView, ctx->js.c_str(), nullptr, nullptr, nullptr);
    delete ctx;
    return G_SOURCE_REMOVE;
}

struct UiAppState {
    GtkWidget*     window = nullptr;
    WebKitWebView* webView = nullptr;
    std::string    initPath;
};

static std::string DecodeFileUri(const std::string& uri) {
    std::string p = uri;
    if (p.rfind("file://", 0) == 0) p.erase(0, 7);
    while (!p.empty() && (p.back() == '\r' || p.back() == '\n')) p.pop_back();
    std::string out;
    out.reserve(p.size());
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i] == '%' && i + 2 < p.size()) {
            int hi = std::tolower(static_cast<unsigned char>(p[i + 1]));
            int lo = std::tolower(static_cast<unsigned char>(p[i + 2]));
            auto hex = [](int c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
                return -1;
            };
            int h = hex(hi), l = hex(lo);
            if (h >= 0 && l >= 0) {
                out.push_back(static_cast<char>((h << 4) | l));
                i += 2;
                continue;
            }
        }
        out.push_back(p[i]);
    }
    return out;
}

static void SendJsonToWebView(WebKitWebView* webView, const std::string& jsonStr) {
    auto* ctx = new EvalCtx{ webView, "window.__unlockerNativeCallback('" + EscapeJs(jsonStr) + "');" };
    g_idle_add(RunJsOnMain, ctx);
}

static void OnLoadChanged(WebKitWebView* webView, WebKitLoadEvent loadEvent, gpointer user_data) {
    if (loadEvent != WEBKIT_LOAD_FINISHED) return;
    auto* st = static_cast<UiAppState*>(user_data);
    std::string initJson = "{\"__platform\":\"linux\",\"__init_path\":" +
                           unlocker::json::Quote(st->initPath) + "}";
    SendJsonToWebView(webView, initJson);
}

static void OnDragDataReceived(GtkWidget*, GdkDragContext* context, gint, gint,
                               GtkSelectionData* data, guint, guint time, gpointer user_data) {
    auto* st = static_cast<UiAppState*>(user_data);
    gchar** uris = gtk_selection_data_get_uris(data);
    if (uris && uris[0]) {
        std::string path = DecodeFileUri(uris[0]);
        SendJsonToWebView(st->webView, "{\"__picked_path\":" + unlocker::json::Quote(path) + "}");
    }
    if (uris) g_strfreev(uris);
    gtk_drag_finish(context, TRUE, FALSE, time);
}

static void OnScriptMessage(WebKitUserContentManager*, WebKitJavascriptResult* result, gpointer user_data) {
    auto* st = static_cast<UiAppState*>(user_data);
    JSCValue* val = webkit_javascript_result_get_js_value(result);
    gchar* jsonCStr = jsc_value_to_json(val, 0);
    if (!jsonCStr) return;
    std::string payload(jsonCStr);
    g_free(jsonCStr);

    if (unlocker::webui::ExtractJsonString(payload, "action") == "browse") {
        GtkWidget* dlg = gtk_file_chooser_dialog_new(
            "Select File or Folder",
            GTK_WINDOW(st->window),
            GTK_FILE_CHOOSER_ACTION_OPEN,
            "_Cancel", GTK_RESPONSE_CANCEL,
            "_Open", GTK_RESPONSE_ACCEPT,
            nullptr);
        std::string picked;
        if (gtk_dialog_run(GTK_DIALOG(dlg)) == GTK_RESPONSE_ACCEPT) {
            gchar* fn = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dlg));
            if (fn) { picked = fn; g_free(fn); }
        }
        gtk_widget_destroy(dlg);
        SendJsonToWebView(st->webView, "{\"__picked_path\":" + unlocker::json::Quote(picked) + "}");
        return;
    }

    WebKitWebView* webView = st->webView;
    std::thread([webView, payload]() {
        std::string resp = unlocker::webui::HandleApiPayload(payload);
        SendJsonToWebView(webView, resp);
    }).detach();
}

} // namespace

int main(int argc, char** argv) {
    gtk_init(&argc, &argv);
    UiAppState state;
    state.initPath = (argc > 1 && argv[1] && argv[1][0] != '-') ? argv[1] : "";

    GtkWidget* window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(window), "Unlocker");
    gtk_window_set_default_size(GTK_WINDOW(window), 660, 440);
    g_signal_connect(window, "destroy", G_CALLBACK(gtk_main_quit), nullptr);

    WebKitUserContentManager* mgr = webkit_user_content_manager_new();
    GtkWidget* webView = webkit_web_view_new_with_user_content_manager(mgr);
    state.window = window;
    state.webView = WEBKIT_WEB_VIEW(webView);

    g_signal_connect(mgr, "script-message-received::unlocker", G_CALLBACK(OnScriptMessage), &state);
    webkit_user_content_manager_register_script_message_handler(mgr, "unlocker");
    g_signal_connect(webView, "load-changed", G_CALLBACK(OnLoadChanged), &state);

    static const GtkTargetEntry dropTargets[] = { { const_cast<gchar*>("text/uri-list"), 0, 0 } };
    gtk_drag_dest_set(webView, GTK_DEST_DEFAULT_ALL, dropTargets, 1, GDK_ACTION_COPY);
    g_signal_connect(webView, "drag-data-received", G_CALLBACK(OnDragDataReceived), &state);

    gtk_container_add(GTK_CONTAINER(window), webView);
    webkit_web_view_load_html(WEBKIT_WEB_VIEW(webView), unlocker::webui::GetHtmlDocument(), "http://localhost/");

    gtk_widget_show_all(window);
    gtk_main();
    return 0;
}

#else

int main(int argc, char** argv) {
    std::string initPath = (argc > 1 && argv[1][0] != '-') ? argv[1] : "";
    return unlocker::webui::RunEmbeddedWebUiServer(initPath, true);
}

#endif

#endif // __linux__
