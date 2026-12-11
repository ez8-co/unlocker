/*
  unlocker -- macOS Finder Quick Action / Services Context Menu Registration
  Installs ~/Library/Services/Unlocker.workflow (or /Library/Services/Unlocker.workflow with --machine)
  so users can right-click any file, folder, or volume in Finder -> Quick Actions / Services -> 解除占用 (Unlocker).
  Copyright (c) 2010-2026 <http://ez8.co> <orca.zhang@yahoo.com>
  Released under the MIT License.
*/
#pragma once

#if defined(__APPLE__)

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits.h>
#include <mach-o/dyld.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace unlocker {
namespace macos_shell_ext {

struct ShellExtStatus {
    bool        installed = false;
    bool        per_machine = false;
    std::string workflow_path;
    std::string gui_path;
};

inline std::string GetExecutableDirMacOS() {
    uint32_t size = 0;
    ::_NSGetExecutablePath(nullptr, &size);
    std::string buf(size, '\0');
    if (::_NSGetExecutablePath(&buf[0], &size) != 0) return ".";
    char resolved[PATH_MAX] = {0};
    const char* p = (::realpath(buf.c_str(), resolved) != nullptr) ? resolved : buf.c_str();
    std::string s(p);
    size_t pos = s.find_last_of('/');
    return (pos == std::string::npos) ? "." : s.substr(0, pos);
}

inline std::string ResolveGuiOrCliPathMacOS() {
    std::string dir = GetExecutableDirMacOS();
    // Check .app bundles first so case-insensitive APFS never confuses /Unlocker with /unlocker CLI
    const char* appCandidates[] = {
        "/../MacOS/Unlocker",
        "/Unlocker.app/Contents/MacOS/Unlocker"
    };
    for (const char* rel : appCandidates) {
        std::string p = dir + rel;
        char resolved[PATH_MAX] = {0};
        if (::realpath(p.c_str(), resolved) != nullptr && ::access(resolved, X_OK) == 0) {
            return std::string(resolved);
        }
    }
    const char* home = ::getenv("HOME");
    if (home && *home) {
        std::string userApp = std::string(home) + "/Applications/Unlocker.app/Contents/MacOS/Unlocker";
        if (::access(userApp.c_str(), X_OK) == 0) return userApp;
    }
    if (::access("/Applications/Unlocker.app/Contents/MacOS/Unlocker", X_OK) == 0) {
        return "/Applications/Unlocker.app/Contents/MacOS/Unlocker";
    }
    const char* guiCandidates[] = {
        "/unlocker-gui",
        "/../MacOS/unlocker-gui"
    };
    for (const char* rel : guiCandidates) {
        std::string p = dir + rel;
        char resolved[PATH_MAX] = {0};
        if (::realpath(p.c_str(), resolved) != nullptr && ::access(resolved, X_OK) == 0) {
            return std::string(resolved);
        }
    }
    return dir + "/unlocker";
}

inline std::string GetWorkflowPath(bool perMachine) {
    if (perMachine) return "/Library/Services/Unlocker.workflow";
    const char* home = ::getenv("HOME");
    std::string h = home ? home : "";
    return h + "/Library/Services/Unlocker.workflow";
}

inline bool MkdirP(const std::string& path) {
    if (path.empty()) return false;
    std::string cur;
    size_t i = 0;
    if (path[0] == '/') { cur = "/"; i = 1; }
    while (i <= path.size()) {
        size_t next = path.find('/', i);
        std::string seg = (next == std::string::npos) ? path.substr(i) : path.substr(i, next - i);
        if (!seg.empty()) {
            if (cur.size() > 1 || (cur.size() == 1 && cur[0] != '/')) cur += '/';
            cur += seg;
            if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
        }
        if (next == std::string::npos) break;
        i = next + 1;
    }
    return true;
}

inline bool RemoveTreeMacOS(const std::string& p) {
    std::string quoted = "'";
    for (char c : p) {
        if (c == '\'') quoted += "'\\''";
        else quoted += c;
    }
    quoted += "'";
    return ::system(("rm -rf " + quoted).c_str()) == 0;
}

inline std::string XmlEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default:  out.push_back(c); break;
        }
    }
    return out;
}

inline ShellExtStatus QueryStatus() {
    ShellExtStatus st;
    st.gui_path = ResolveGuiOrCliPathMacOS();
    std::string userWf = GetWorkflowPath(false);
    std::string sysWf = GetWorkflowPath(true);
    if (::access((userWf + "/Contents/document.wflow").c_str(), F_OK) == 0) {
        st.installed = true;
        st.per_machine = false;
        st.workflow_path = userWf;
    } else if (::access((sysWf + "/Contents/document.wflow").c_str(), F_OK) == 0) {
        st.installed = true;
        st.per_machine = true;
        st.workflow_path = sysWf;
    } else {
        st.workflow_path = userWf;
    }
    return st;
}

inline bool Install(bool perMachine, std::string& errOut) {
    std::string wf = GetWorkflowPath(perMachine);
    std::string contents = wf + "/Contents";
    if (!MkdirP(contents)) {
        errOut = "Failed to create " + contents + " (" + std::strerror(errno) + ")";
        return false;
    }

    const std::string infoPlist =
R"(<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>NSServices</key>
	<array>
		<dict>
			<key>NSIconName</key>
			<string>NSActionTemplate</string>
			<key>NSMenuItem</key>
			<dict>
				<key>default</key>
				<string>解除占用 (Unlocker)</string>
			</dict>
			<key>NSMessage</key>
			<string>runWorkflowAsService</string>
			<key>NSRequiredContext</key>
			<dict>
				<key>NSApplicationIdentifier</key>
				<string>com.apple.finder</string>
			</dict>
			<key>NSSendFileTypes</key>
			<array>
				<string>public.item</string>
			</array>
		</dict>
	</array>
</dict>
</plist>
)";

    std::string targetBin = ResolveGuiOrCliPathMacOS();
    std::string shellCmd;
    const std::string appSuffix = ".app/Contents/MacOS/Unlocker";
    if (targetBin.size() > appSuffix.size() &&
        targetBin.compare(targetBin.size() - appSuffix.size(), appSuffix.size(), appSuffix) == 0) {
        std::string appBundle = targetBin.substr(0, targetBin.size() - std::string("/Contents/MacOS/Unlocker").size());
        shellCmd = "open -a \"" + appBundle + "\" --args \"$@\"";
    } else if (targetBin.size() >= 8 && targetBin.compare(targetBin.size() - 8, 8, "unlocker") == 0) {
        shellCmd = "for f in \"$@\"; do \"" + targetBin + "\" ui \"$f\" >/dev/null 2>&1 & done";
    } else {
        shellCmd = "for f in \"$@\"; do \"" + targetBin + "\" \"$f\" >/dev/null 2>&1 & done";
    }

    const std::string docWflow =
std::string(R"(<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AMApplicationBuild</key>
	<string>523</string>
	<key>AMApplicationVersion</key>
	<string>2.10</string>
	<key>AMDocumentVersion</key>
	<string>2</string>
	<key>actions</key>
	<array>
		<dict>
			<key>action</key>
			<dict>
				<key>AMAccepts</key>
				<dict>
					<key>Container</key>
					<string>List</string>
					<key>Optional</key>
					<true/>
					<key>Types</key>
					<array>
						<string>com.apple.cocoa.path</string>
					</array>
				</dict>
				<key>AMActionVersion</key>
				<string>2.0.3</string>
				<key>AMApplication</key>
				<array>
					<string>Automator</string>
				</array>
				<key>AMCategory</key>
				<string>AMCategoryUtilities</string>
				<key>AMName</key>
				<string>Run Shell Script</string>
				<key>ActionBundlePath</key>
				<string>/System/Library/Automator/Run Shell Script.action</string>
				<key>ActionName</key>
				<string>Run Shell Script</string>
				<key>ActionParameters</key>
				<dict>
					<key>COMMAND_STRING</key>
					<string>)") + XmlEscape(shellCmd) + R"(</string>
					<key>CheckedForUserDefaultShell</key>
					<true/>
					<key>inputMethod</key>
					<integer>1</integer>
					<key>shell</key>
					<string>/bin/zsh</string>
					<key>source</key>
					<string></string>
				</dict>
				<key>BundleIdentifier</key>
				<string>com.apple.RunShellScript</string>
				<key>CFBundleVersion</key>
				<string>2.0.3</string>
			</dict>
		</dict>
	</array>
	<key>connectors</key>
	<dict/>
	<key>workflowMetaData</key>
	<dict>
		<key>serviceApplicationBundleID</key>
		<string>com.apple.finder</string>
		<key>serviceApplicationPath</key>
		<string>/System/Library/CoreServices/Finder.app</string>
		<key>serviceInputTypeIdentifier</key>
		<string>com.apple.Automator.fileSystemObject</string>
		<key>serviceOutputTypeIdentifier</key>
		<string>com.apple.Automator.nothing</string>
		<key>serviceProcessesInput</key>
		<integer>0</integer>
		<key>systemImageName</key>
		<string>NSActionTemplate</string>
		<key>useAutomaticInputType</key>
		<integer>0</integer>
		<key>workflowTypeIdentifier</key>
		<string>com.apple.Automator.servicesMenu</string>
	</dict>
</dict>
</plist>
)";

    {
        std::ofstream f1(contents + "/Info.plist", std::ios::binary | std::ios::trunc);
        if (!f1) { errOut = "Failed to write Info.plist"; return false; }
        f1 << infoPlist;
    }
    {
        std::ofstream f2(contents + "/document.wflow", std::ios::binary | std::ios::trunc);
        if (!f2) { errOut = "Failed to write document.wflow"; return false; }
        f2 << docWflow;
    }

    ::system(("touch " + [&]() {
        std::string q = "'";
        for (char c : wf) { if (c == '\'') q += "'\\''"; else q += c; }
        return q + "'";
    }() + " >/dev/null 2>&1").c_str());
    ::system("/System/Library/CoreServices/pbs -flush >/dev/null 2>&1");
    ::system("/System/Library/CoreServices/pbs -update >/dev/null 2>&1");
    return true;
}

inline bool Uninstall(bool perMachine, std::string& errOut) {
    std::string wf = GetWorkflowPath(perMachine);
    if (::access(wf.c_str(), F_OK) == 0 && !RemoveTreeMacOS(wf)) {
        errOut = "Failed to remove " + wf;
        return false;
    }
    ::system("/System/Library/CoreServices/pbs -flush >/dev/null 2>&1");
    return true;
}

} // namespace macos_shell_ext
} // namespace unlocker

#endif // __APPLE__
