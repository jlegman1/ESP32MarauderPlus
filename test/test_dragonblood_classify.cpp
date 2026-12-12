#include <unity.h>
#include "../esp32_marauder/DragonbloodClassify.h"

using namespace marauder;

void setUp(void) {}
void tearDown(void) {}

// RSN element: version, group cipher, 1 pairwise, 1 AKM, caps
static size_t buildRsn(uint8_t* buf, uint8_t akm, uint16_t caps) {
  size_t i = 0;
  buf[i++] = 0x01; buf[i++] = 0x00;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = 0x04;
  buf[i++] = 0x01; buf[i++] = 0x00;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = 0x04;
  buf[i++] = 0x01; buf[i++] = 0x00;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = akm;
  buf[i++] = (uint8_t)(caps & 0xFF); buf[i++] = (uint8_t)(caps >> 8);
  return i;
}

static size_t buildRsn2Akm(uint8_t* buf, uint8_t akmA, uint8_t akmB, uint16_t caps) {
  size_t i = 0;
  buf[i++] = 0x01; buf[i++] = 0x00;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = 0x04;
  buf[i++] = 0x01; buf[i++] = 0x00;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = 0x04;
  buf[i++] = 0x02; buf[i++] = 0x00;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = akmA;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = akmB;
  buf[i++] = (uint8_t)(caps & 0xFF); buf[i++] = (uint8_t)(caps >> 8);
  return i;
}

void test_wpa2_without_pmf_is_direct(void) {
  uint8_t buf[64];
  RsnInfo info;
  size_t n = buildRsn(buf, kAkmPsk, 0x0000);
  TEST_ASSERT_TRUE(parseRsnElement(buf, n, info));
  TEST_ASSERT_TRUE(classify(info) == SecurityClass::Wpa2Only);
  TEST_ASSERT_TRUE(deauthViability(info) == DeauthViability::Direct);
  TEST_ASSERT_FALSE(dragonbloodApplicable(info));
}

void test_wpa2_with_pmf_required_is_window_only(void) {
  uint8_t buf[64];
  RsnInfo info;
  size_t n = buildRsn(buf, kAkmPsk, 0x00C0);
  TEST_ASSERT_TRUE(parseRsnElement(buf, n, info));
  TEST_ASSERT_TRUE(info.pmf == PmfStatus::Required);
  TEST_ASSERT_TRUE(deauthViability(info) == DeauthViability::WindowOnly);
}

void test_transition_mode_is_the_target_case(void) {
  uint8_t buf[64];
  RsnInfo info;
  size_t n = buildRsn2Akm(buf, kAkmPsk, kAkmSae, 0x0040);
  TEST_ASSERT_TRUE(parseRsnElement(buf, n, info));
  TEST_ASSERT_TRUE(classify(info) == SecurityClass::Wpa3Transition);
  TEST_ASSERT_TRUE(deauthViability(info) == DeauthViability::Direct);
  TEST_ASSERT_TRUE(dragonbloodApplicable(info));
}

void test_wpa3_only_is_not_applicable(void) {
  uint8_t buf[64];
  RsnInfo info;
  size_t n = buildRsn(buf, kAkmSae, 0x00C0);
  TEST_ASSERT_TRUE(parseRsnElement(buf, n, info));
  TEST_ASSERT_TRUE(classify(info) == SecurityClass::Wpa3Only);
  TEST_ASSERT_TRUE(deauthViability(info) == DeauthViability::WindowOnly);
  TEST_ASSERT_FALSE(dragonbloodApplicable(info));
}

void test_owe_is_classified(void) {
  uint8_t buf[64];
  RsnInfo info;
  size_t n = buildRsn(buf, kAkmOwe, 0x00C0);
  TEST_ASSERT_TRUE(parseRsnElement(buf, n, info));
  TEST_ASSERT_TRUE(classify(info) == SecurityClass::Owe);
}

void test_truncated_element_does_not_overrun(void) {
  uint8_t buf[64];
  RsnInfo info;
  buildRsn(buf, kAkmSae, 0x00C0);
  TEST_ASSERT_FALSE(parseRsnElement(buf, 5, info));
  TEST_ASSERT_TRUE(classify(info) == SecurityClass::Unknown);
}

void test_element_walker_finds_rsn_after_ssid(void) {
  uint8_t buf[64];
  uint8_t body[80];
  RsnInfo info;
  size_t b = 0;

  body[b++] = 0x00; body[b++] = 4;
  body[b++] = 'T'; body[b++] = 'e'; body[b++] = 's'; body[b++] = 't';
  body[b++] = kRsnElementId;
  size_t rsn_len = buildRsn(buf, kAkmSae, 0x00C0);
  body[b++] = (uint8_t)rsn_len;
  for (size_t k = 0; k < rsn_len; k++) body[b++] = buf[k];

  const uint8_t* found = nullptr;
  size_t found_len = 0;
  TEST_ASSERT_TRUE(findRsnElement(body, b, &found, &found_len));
  TEST_ASSERT_TRUE(parseRsnElement(found, found_len, info));
  TEST_ASSERT_TRUE(classify(info) == SecurityClass::Wpa3Only);
}

void setup(void) {
  UNITY_BEGIN();
  RUN_TEST(test_wpa2_without_pmf_is_direct);
  RUN_TEST(test_wpa2_with_pmf_required_is_window_only);
  RUN_TEST(test_transition_mode_is_the_target_case);
  RUN_TEST(test_wpa3_only_is_not_applicable);
  RUN_TEST(test_owe_is_classified);
  RUN_TEST(test_truncated_element_does_not_overrun);
  RUN_TEST(test_element_walker_finds_rsn_after_ssid);
  UNITY_END();
}

void loop(void) {}