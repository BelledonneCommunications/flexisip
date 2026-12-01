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

#pragma once

#include <sys/resource.h>
#include <typeinfo>

#include "flexisip/flexisip-exception.hh"
#include "flexisip/logmanager.hh"
#include "utils/asserts.hh"

namespace flexisip::tester {

/**
 * Lower the soft RLIMIT_NOFILE down to zero so that any socket() call fails with EMFILE.
 * Failure paths must throw instead of exiting the tester process.
 */
class PreventOpeningNewFileDescriptors {
public:
	PreventOpeningNewFileDescriptors() {
		// Warm up the UBSan dynamic-type cache used by the typeid() checks on caught exceptions: its first
		// run needs to open a pipe (IsAccessibleMemoryRange), which the sabotage forbids.
		try {
			throw FlexisipException{};
		} catch (const FlexisipException& exception) {
			BC_ASSERT_TRUE(typeid(exception) == typeid(FlexisipException));
		}
		// Warm up the sanitizer instrumentation on the int logging path used by the sabotaged code: its vptr
		// check runs only once per process and needs to open files, which the sabotage forbids.
		int sanitizerWarmUp = 0;
		SLOGE << sanitizerWarmUp;
		BC_HARD_ASSERT(getrlimit(RLIMIT_NOFILE, &mLimits) != -1);
		mPrevious = mLimits.rlim_cur;
		mLimits.rlim_cur = 0;
		BC_HARD_ASSERT(setrlimit(RLIMIT_NOFILE, &mLimits) != -1);
	}
	~PreventOpeningNewFileDescriptors() {
		mLimits.rlim_cur = mPrevious;
		BC_HARD_ASSERT(setrlimit(RLIMIT_NOFILE, &mLimits) != -1);
	}

private:
	rlimit mLimits{};
	rlim_t mPrevious = 0;
};

} // namespace flexisip::tester
