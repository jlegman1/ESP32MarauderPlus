#include "../esp32_marauder/DragonbloodClassify.h"
#include <cassert>
#include <cstdio>

using namespace marauder;

// RSN element: version, group cipher, 1 pairwise, 1 AKM, caps
static size_t buildRsn(uint8_t* buf, uint8_t akm, uint16_t caps) {
  size_t i = 0;
  buf[i++] = 0x01; buf[i++] = 0x00;                                   // version 1
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = 0x04; // group CCMP
  buf[i++] = 0x01; buf[i++] = 0x00;                                   // pairwise count 1
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = 0x04; // pairwise CCMP
  buf[i++] = 0x01; buf[i++] = 0x00;                                   // akm count 1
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
  buf[i++] = 0x02; buf[i++] = 0x00;                                   // akm count 2
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = akmA;
  buf[i++] = 0x00; buf[i++] = 0x0F; buf[i++] = 0xAC; buf[i++] = akmB;
  buf[i++] = (uint8_t)(caps & 0xFF); buf[i++] = (uint8_t)(caps >> 8);
  return i;
}

int main() {
  uint8_t buf[64];
  RsnInfo info;

  // WPA2, no PMF
  size_t n = buildRsn(buf, kAkmPsk, 0x0000);
  info = RsnInfo{};
  assert(parseRsnElement(buf, n, info));
  assert(classify(info) == SecurityClass::Wpa2Only);
  assert(deauthViability(info) == DeauthViability::Direct);
  assert(!dragonbloodApplicable(info));  // not transition

  // WPA2 with PMF required
  n = buildRsn(buf, kAkmPsk, 0x00C0);
  info = RsnInfo{};
  assert(parseRsnElement(buf, n, info));
  assert(info.pmf == PmfStatus::Required);
  assert(deauthViability(info) == DeauthViability::WindowOnly);

  // transition mode, PMF capable only -> the target case
  n = buildRsn2Akm(buf, kAkmPsk, kAkmSae, 0x0040);
  info = RsnInfo{};
  assert(parseRsnElement(buf, n, info));
  assert(classify(info) == SecurityClass::Wpa3Transition);
  assert(deauthViability(info) == DeauthViability::Direct);
  assert(dragonbloodApplicable(info));

  // WPA3-only, PMF required
  n = buildRsn(buf, kAkmSae, 0x00C0);
  info = RsnInfo{};
  assert(parseRsnElement(buf, n, info));
  assert(classify(info) == SecurityClass::Wpa3Only);
  assert(deauthViability(info) == DeauthViability::WindowOnly);
  assert(!dragonbloodApplicable(info));

  // OWE
  n = buildRsn(buf, kAkmOwe, 0x00C0);
  info = RsnInfo{};
  assert(parseRsnElement(buf, n, info));
  assert(classify(info) == SecurityClass::Owe);

  // truncated element must not read past the end
  info = RsnInfo{};
  assert(!parseRsnElement(buf, 5, info));
  assert(classify(info) == SecurityClass::Unknown);

  // element walker: SSID then RSN
  uint8_t body[80];
  size_t b = 0;
  body[b++] = 0x00; body[b++] = 4;
  body[b++] = 'T'; body[b++] = 'e'; body[b++] = 's'; body[b++] = 't';
  body[b++] = kRsnElementId;
  size_t rsn_len = buildRsn(buf, kAkmSae, 0x00C0);
  body[b++] = (uint8_t)rsn_len;
  for (size_t k = 0; k < rsn_len; k++) body[b++] = buf[k];

  const uint8_t* found = nullptr;
  size_t found_len = 0;
  assert(findRsnElement(body, b, &found, &found_len));
  info = RsnInfo{};
  assert(parseRsnElement(found, found_len, info));
  assert(classify(info) == SecurityClass::Wpa3Only);

  printf("dragonblood classifier: all cases pass\n");
  return 0;
}