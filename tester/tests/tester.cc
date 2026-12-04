/*
    Flexisip, a flexible SIP proxy server with media capabilities.
    Copyright (C) 2010-2026 Belledonne Communications SARL, All rights reserved.

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "tester.hh"

#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdlib>
#include <filesystem>
#include <string>

#include "bctoolbox/logging.h"
#include "bctoolbox/tester.h"
#include "belr/grammarbuilder.h"
#include "linphone++/linphone.hh"
#include "sofia-sip/sip_header.h"
#include "sofia-sip/su_log.h"

#ifdef HAVE_CONFIG_H
#include "flexisip-config.h"
#endif

#include "flexisip/logmanager.hh"
#include "tester/flexisip-tester-config.hh"
#include "utils/asserts.hh"

namespace flexisip::tester {

namespace {

LoggerParameters params{
    .enableStandardOutput = true,
    .level = BCTBX_LOG_WARNING,
    .enableUserErrors = true,
};

std::filesystem::path logFilePath{};

/**
 * Extra Flexisip-specific command line arguments, displayed by the usage helper.
 */
constexpr auto kTesterHelper =
    "\t\t\t--disable-stdout (disable test logs in the standard output)\n"
    "\t\t\t--default-test-timeout <seconds> (override the default wait timeout of the test assertions, in seconds)";

} // namespace

static int verbose_arg_func(const char*) {
	LogManager::get().setLogLevel(BCTBX_LOG_DEBUG);
	su_log_set_level(nullptr, 9);
	return 0;
}

static int silent_arg_func([[maybe_unused]] const char* arg) {
	LogManager::get().setLogLevel(BCTBX_LOG_FATAL);
	LogManager::enableUserErrors(false);
	su_log_set_level(nullptr, 0);
	return 0;
}

/**
 * Write logs to the log-file ignoring log levels and without formatting.
 */
static void logTofile(const char* fmt, va_list args) {
	auto logFile = fopen(logFilePath.c_str(), "a");
	if (logFile != nullptr) {
		vfprintf(logFile, fmt, args);
		fprintf(logFile, "\n");
		fflush(logFile);
		fclose(logFile);
	}
}

/**
 * Log handler enabling to ignore log levels and log formatting.
 */
static void log_handler(int lev, const char* fmt, va_list args) {
#ifdef _WIN32
	vfprintf(lev == BCTBX_LOG_ERROR ? stderr : stdout, fmt, args);
	fprintf(lev == BCTBX_LOG_ERROR ? stderr : stdout, "\n");
#else
	va_list cap;
	va_copy(cap, args);
	vfprintf(lev == BCTBX_LOG_ERROR ? stderr : stdout, fmt, cap);
	fprintf(lev == BCTBX_LOG_ERROR ? stderr : stdout, "\n");
	va_end(cap);
#endif

	if (!logFilePath.empty()) {
#ifdef _WIN32
		logTofile(fmt, args);
#else
		va_list cap;
		va_copy(cap, args);
		logTofile(fmt, cap);
		va_end(cap);
#endif
	}
}

void flexisip_tester_add_grammar_loader_path(const std::string& path) {
	belr::GrammarLoader::get().addPath(path);
}

void flexisip_tester_set_factory_resources_path(const std::string& path) {
	linphone::Factory::get()->setTopResourcesDir(path);
}

void flexisip_tester_init() {
	LogManager::get().configure(params);

	su_log_redirect(
	    nullptr,
	    [](void*, const char* fmt, va_list ap) {
		    // remove final \n from SofiaSip
		    std::string copy{fmt, strlen(fmt) - 1};
		    LOGDV(copy.c_str(), ap);
	    },
	    nullptr);
	bc_tester_set_verbose_func(verbose_arg_func);
	bc_tester_set_silent_func(silent_arg_func);
	bc_tester_init(log_handler, BCTBX_LOG_MESSAGE, BCTBX_LOG_ERROR, ".");

	// Make the default resource dir point to the 'tester' directory in the source code
	bc_tester_set_resource_dir_prefix(FLEXISIP_TESTER_DATA_SRCDIR);

	// Location of the grammar files
	constexpr auto kAuthDbLocalGrammarLocation = FLEXISIP_ROOT_DIR "/share";
	constexpr auto kVCardLocalGrammarLocation = FLEXISIP_ROOT_DIR "/linphone-sdk/belcard/src";
	constexpr auto kSdpLocalGrammarLocation = FLEXISIP_ROOT_DIR "/linphone-sdk/belle-sip/src/sdp";
	constexpr auto kSipLocalGrammarLocation = FLEXISIP_ROOT_DIR "/linphone-sdk/belle-sip/src/sip";
	constexpr auto kLibLinphoneLocalGrammarLocation = FLEXISIP_ROOT_DIR "/linphone-sdk/liblinphone/share";

	flexisip_tester_add_grammar_loader_path(kAuthDbLocalGrammarLocation);
	flexisip_tester_add_grammar_loader_path(kVCardLocalGrammarLocation);
	flexisip_tester_add_grammar_loader_path(kSdpLocalGrammarLocation);
	flexisip_tester_add_grammar_loader_path(kSipLocalGrammarLocation);
	flexisip_tester_add_grammar_loader_path(kLibLinphoneLocalGrammarLocation);

	flexisip_tester_set_factory_resources_path(FLEXISIP_ROOT_DIR);

	// We must ignore SIGPIPE to avoid the process being killed when a socket is closed by the peer.
	// Therefore, we are able to test error cases.
	signal(SIGPIPE, SIG_IGN);
}

void flexisip_tester_uninit() {
	bc_tester_uninit();
}

} // namespace flexisip::tester

int main(int argc, char* argv[]) {
	using namespace flexisip::tester;

	flexisip_tester_init();

	for (auto i = 1; i < argc; ++i) {
		// Parse custom Flexisip command line arguments.
		if (strcmp(argv[i], "--disable-stdout") == 0) {
			params.enableStandardOutput = false;
			flexisip::LogManager::get().configure(params);
			continue;
		}

		if (strcmp(argv[i], "--default-test-timeout") == 0) {
			if (i + 1 < argc) {
				try {
					setDefaultLoopMinimumDuration(std::chrono::seconds{std::stoi(argv[i + 1])});
					++i;
					continue;
				} catch (const std::exception&) {
					// Fall through to the usage helper.
				}
			}
			bc_tester_helper(argv[0], kTesterHelper);
			return -2;
		}

		// Parse bctoolbox command line arguments.
		const auto ret = bc_tester_parse_args(argc, argv, i);
		if (ret > 0) {
			if (strcmp(argv[i], "--log-file") == 0) {
				// bc_tester_parse_args already checked if the log file argument is present
				std::filesystem::path filePath{argv[i + 1]};
				logFilePath = filePath.parent_path().empty() ? std::filesystem::current_path() / filePath : filePath;
			}
			i += ret - 1;
			continue;
		}
		if (ret < 0) bc_tester_helper(argv[0], kTesterHelper);
		return ret;
	}

	/*tell parser to support extra headers */
	sip_update_default_mclass(sip_extend_mclass(NULL));

	const auto ret = bc_tester_start(argv[0]);

	flexisip_tester_uninit();
	return ret;
}