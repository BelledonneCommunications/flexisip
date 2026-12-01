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

#include <future>

#include <sys/resource.h>

#include "flexisip/flexisip-exception.hh"
#include "utils/listening-socket.hh"
#include "utils/test-patterns/test.hh"
#include "utils/test-suite.hh"

using namespace std;
using namespace flexisip;

namespace flexisip::tester {
namespace {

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

void listenUntilBindsEphemeralPort() {
	promise<uint16_t> portBarrier{};
	auto portFuture = portBarrier.get_future();
	promise<void> barrier{};
	auto listener = async(launch::async,
	                      [&portBarrier, &barrier] { ListeningSocket::listenUntil(std::move(portBarrier), barrier); });

	const auto port = portFuture.get();
	BC_ASSERT_TRUE(port != 0);

	barrier.set_value();
	listener.wait();
}

void pickFreePortThrowsWhenSocketCreationFails() {
	PreventOpeningNewFileDescriptors sabotage{};
	BC_ASSERT_THROWN(pickFreePort(), FlexisipException);
}

void reservedPortThrowsWhenSocketCreationFails() {
	PreventOpeningNewFileDescriptors sabotage{};
	BC_ASSERT_THROWN(ReservedPort{}, FlexisipException);
}

const TestSuite _{
    "ListeningSocket",
    {
        CLASSY_TEST(listenUntilBindsEphemeralPort),
        CLASSY_TEST(pickFreePortThrowsWhenSocketCreationFails),
        CLASSY_TEST(reservedPortThrowsWhenSocketCreationFails),
    },
    SuiteDuration::Short,
};

} // namespace
} // namespace flexisip::tester
