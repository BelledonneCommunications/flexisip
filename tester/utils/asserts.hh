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

#include <chrono>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "bctoolbox/tester.h"
#include "linphone++/linphone.hh"
#include "test-patterns/test.hh"

namespace flexisip::tester {

struct AssertionResult {
	const char* const file;
	const int line;
	std::string reason;

	// Non-logging check, e.g. for use in conditions.
	[[nodiscard]] bool passed() const {
		return reason.empty();
	}

	// Asserts that the assertion passed. Logs the error otherwise.
	bool assert_passed() const {
		return bc_assert(file, line, passed(), reason.c_str());
	}

	void hard_assert_passed() const {
		bc_hard_assert(file, line, passed(), reason.c_str());
	}

	AssertionResult(const char* const file, const int line, const char* const reason)
	    : file(file), line(line), reason(reason == nullptr ? "" : reason) {}

	AssertionResult(const bool b) // Convert from bool for seemless integration with existing code
	    : file(__FILE__), line(__LINE__),
	      reason(b ? "" : "Context Missing. Please rewrite your test to use AssertionResult instead of bool.") {}
};

#define ASSERTION_FAILED(reason) AssertionResult(__FILE__, __LINE__, "ASSERTION_FAILED(" reason ")")
#define ASSERTION_PASSED() AssertionResult(__FILE__, __LINE__, nullptr)
#define ASSERTION_CONTINUE() AssertionResult(false)

#define FAIL_IF(assertion)                                                                                             \
	if (assertion) return AssertionResult(__FILE__, __LINE__, "FAIL_IF(" #assertion ")")

#define LOOP_ASSERTION(assertion)                                                                                      \
	AssertionResult(__FILE__, __LINE__, (assertion) ? nullptr : "LOOP_ASSERTION(" #assertion ")")

#define ASSERT_PASSED(assertionResult)                                                                                 \
	bc_assert(__FILE__, __LINE__, assertionResult.assert_passed(), "ASSERT_PASSED(" #assertionResult ")")

constexpr auto kDefaultSleepInterval = std::chrono::nanoseconds(std::chrono::milliseconds(10));
constexpr auto kNoSleep = std::chrono::nanoseconds(0);

/**
 * The wait loops enforce at least one iteration per this duration of timeout, so that slow machines
 * (where a single iteration takes a long time) keep retrying proportionally longer before giving up.
 */
constexpr auto kMinimumLoopPer = std::chrono::milliseconds(250);

/**
 * Short timeout for waits that are expected to fail (e.g. asserting that a client did NOT receive
 * a call): a failing wait runs for the whole timeout plus a minimum number of loop iterations, so
 * those waits must stay short to keep the tests fast. Use with forceIterateThenAssert.
 */
inline constexpr std::chrono::seconds kExpectedFailureWaitTimeout{1};

/**
 * The minimum duration the BcAssert wait loops iterate for when no explicit timeout is given.
 * Can be overridden at runtime with setDefaultLoopMinimumDuration() (through the flexisip_tester
 * "--default-test-timeout" argument).
 */
std::chrono::seconds defaultLoopMinimumDuration();

/**
 * Override the default loop minimum duration used by the BcAssert wait loops.
 */
void setDefaultLoopMinimumDuration(std::chrono::seconds duration);

template <const std::chrono::nanoseconds& sleepBetweenIterations = kDefaultSleepInterval>
class BcAssert {
public:
	BcAssert() = default;
	BcAssert(const std::initializer_list<std::function<void()>>& mIterateFuncs) : mIterateFuncs(mIterateFuncs) {}
	void addCustomIterate(const std::function<void()>& iterate) {
		mIterateFuncs.push_back(iterate);
	}

	/**
	 * Use this function with timeout > defaultLoopMinimumDuration().
	 * Ideally use "defaultLoopMinimumDuration() + Xs" or "defaultLoopMinimumDuration() * X".
	 * At least one iteration is executed per kMinimumLoopPer of timeout, so that slow machines
	 * keep retrying proportionally longer before giving up.
	 */
	template <typename Func>
	[[nodiscard]] AssertionResult waitUntil(const std::chrono::duration<double> timeout, Func&& condition) const {
		const auto timeLimit = std::chrono::steady_clock::now() + timeout;
		const auto minimumIterations = static_cast<int>(
		    std::chrono::duration_cast<std::chrono::milliseconds>(timeout).count() / kMinimumLoopPer.count());

		return loopAssert(
		    [&timeLimit, minimumIterations](const int iterations) {
			    return iterations >= minimumIterations && timeLimit < std::chrono::steady_clock::now();
		    },
		    std::forward<Func>(condition));
	}

	template <typename Func>
	[[nodiscard]] AssertionResult wait(Func condition) {
		return waitUntil(defaultLoopMinimumDuration(), condition);
	}

	/**
	 * Iterate for at least "iterations" number of iterations and at least "minTime" milliseconds.
	 * Then test the provided condition and return the result.
	 */
	template <typename Func>
	[[nodiscard]] AssertionResult
	forceIterateThenAssert(const int minIterations, std::chrono::milliseconds minTime, Func condition) const {
		const auto before = std::chrono::system_clock::now();
		int iterations = 0;
		for (; (iterations < minIterations) || (before + minTime > std::chrono::system_clock::now()); ++iterations) {
			iterateAllOnce();
		}

		AssertionResult result = condition();
		if (!result.passed()) {
			result.reason += "\n -> Failed after " + std::to_string(iterations) + " iterations and " +
			                 std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
			                                    std::chrono::system_clock::now() - before)
			                                    .count()) +
			                 "ms";
		}
		return result;
	}

	void iterateAllOnce() const {
		for (const auto& iterate : mIterateFuncs) {
			iterate();
		}
	}

private:
	/**
	 * Loop until the assertion passes. The stop condition is given the number of iterations
	 * performed so far and decides when to give up.
	 */
	template <typename AssertFunc, typename StopFunc>
	[[nodiscard]] AssertionResult loopAssert(StopFunc stopCondition, AssertFunc assertion) const {
		const auto before = std::chrono::system_clock::now();
		for (int iterations = 0;; ++iterations) {
			iterateAllOnce();

			AssertionResult result = assertion();
			if (result.passed()) return result;

			if (stopCondition(iterations)) {
				result.reason += "\n -> Still failing after " + std::to_string(iterations) + " iterations and " +
				                 std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
				                                    std::chrono::system_clock::now() - before)
				                                    .count()) +
				                 "ms";
				return result;
			}

			if constexpr (0 < sleepBetweenIterations.count()) {
				std::this_thread::sleep_for(sleepBetweenIterations);
			}
		}
	}

	std::vector<std::function<void()>> mIterateFuncs;
};

} // namespace flexisip::tester