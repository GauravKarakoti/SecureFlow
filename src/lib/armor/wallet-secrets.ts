/**
 * Cryptocurrency wallet secret detection, validation, and redaction (#2852).
 *
 * Pure, dependency-free Node `crypto` + TypeScript detector covering:
 * - 12- and 24-word BIP-39 recovery phrases with SHA-256 checksum validation
 * - Bitcoin WIF private keys (mainnet/testnet, compressed/uncompressed) with Base58Check
 * - Ethereum secp256k1 private keys with scalar bounds, entropy, and context checks
 * - Known documentation example allowlist + custom allowlist normalization
 */

import { createHash } from "node:crypto";
import type { Severity } from "@/lib/severity";

const DEFAULT_REDACTION_PLACEHOLDER = "[REDACTED_BY_THE_PROFESSOR]";

const BIP39_WORD_CHUNKS: readonly string[] = [
  "abandon ability able about above absent absorb abstract absurd abuse access accident",
  "account accuse achieve acid acoustic acquire across act action actor actress actual",
  "adapt add addict address adjust admit adult advance advice aerobic affair afford afraid",
  "again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all",
  "alley allow almost alone alpha already also alter always amateur amazing among amount",
  "amused analyst anchor ancient anger angle angry animal ankle announce annual another",
  "answer antenna antique anxiety any apart apology appear apple approve april arch arctic",
  "area arena argue arm armed armor army around arrange arrest arrive arrow art artefact",
  "artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend",
  "attitude attract auction audit august aunt author auto autumn average avocado avoid",
  "awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance",
  "balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle",
  "beach bean beauty because become beef before begin behave behind believe below belt",
  "bench benefit best betray better between beyond bicycle bid bike bind biology bird birth",
  "bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur",
  "blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom",
  "bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright",
  "bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo",
  "build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer",
  "buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy",
  "cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry",
  "cart case cash casino castle casual cat catalog catch category cattle caught cause",
  "caution cave ceiling celery cement census century cereal certain chair chalk champion",
  "change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken",
  "chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle",
  "citizen city civil claim clap clarify claw clay clean clerk clever click client cliff",
  "climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach",
  "coast coconut code coffee coil coin collect color column combine come comfort comic",
  "common company concert conduct confirm congress connect consider control convince cook",
  "cool copper copy coral core corn correct cost cotton couch country couple course cousin",
  "cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek",
  "crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble",
  "crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion",
  "custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate",
  "debris decade december decide decline decorate decrease deer defense define defy degree",
  "delay deliver demand demise denial dentist deny depart depend deposit depth deputy",
  "derive describe desert design desk despair destroy detail detect develop device devote",
  "diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner",
  "dinosaur direct dirt disagree discover disease dish dismiss disorder display distance",
  "divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor",
  "door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip",
  "drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle",
  "early earn earth easily east easy echo ecology economy edge edit educate effort egg",
  "eight either elbow elder electric elegant element elephant elevator elite else embark",
  "embody embrace emerge emotion employ empower empty enable enact end endless endorse",
  "enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure",
  "enter entire entry envelope episode equal equip era erase erode erosion error erupt",
  "escape essay essence estate eternal ethics evidence evil evoke evolve exact example",
  "excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit",
  "exotic expand expect expire explain expose express extend extra eye eyebrow fabric face",
  "faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion",
  "fat fatal father fatigue fault favorite feature february federal fee feed feel female",
  "fence festival fetch fever few fiber fiction field figure file film filter final find",
  "fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat",
  "flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil",
  "fold follow food foot force forest forget fork fortune forum forward fossil foster found",
  "fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel",
  "fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden",
  "garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine",
  "gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide",
  "glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel",
  "gossip govern gown grab grace grain grant grape grass gravity great green grid grief",
  "grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half",
  "hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health",
  "heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire",
  "history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse",
  "hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle",
  "hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image",
  "imitate immense immune impact impose improve impulse inch include income increase index",
  "indicate indoor industry infant inflict inform inhale inherit initial inject injury",
  "inmate inner innocent input inquiry insane insect inside inspire install intact interest",
  "into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz",
  "jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk",
  "just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite",
  "kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop",
  "large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave",
  "lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level",
  "liar liberty library license life lift light like limb limit link lion liquid list",
  "little live lizard load loan lobster local lock logic lonely long loop lottery loud",
  "lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic",
  "magnet maid mail main major make mammal man manage mandate mango mansion manual maple",
  "marble march margin marine market marriage mask mass master match material math matrix",
  "matter maximum maze meadow mean measure meat mechanic medal media melody melt member",
  "memory mention menu mercy merge merit merry mesh message metal method middle midnight",
  "milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix",
  "mixed mixture mobile model modify mom moment monitor monkey monster month moon moral",
  "more morning mosquito mother motion motor mountain mouse move movie much muffin mule",
  "multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin",
  "narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net",
  "network neutral never news next nice night noble noise nominee noodle normal north nose",
  "notable note nothing notice novel now nuclear number nurse nut oak obey object oblige",
  "obscure observe obtain obvious occur ocean october odor off offer office often oil okay",
  "old olive olympic omit once one onion online only open opera opinion oppose option",
  "orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor",
  "outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair",
  "palace palm panda panel panic panther paper parade parent park parrot party pass patch",
  "path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen",
  "penalty pencil people pepper perfect permit person pet phone photo phrase physical piano",
  "picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place",
  "planet plastic plate play please pledge pluck plug plunge poem poet point polar pole",
  "police pond pony pool popular portion position possible post potato pottery poverty",
  "powder power practice praise predict prefer prepare present pretty prevent price pride",
  "primary print priority prison private prize problem process produce profit program",
  "project promote proof property prosper protect proud provide public pudding pull pulp",
  "pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid",
  "quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar",
  "radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw",
  "razor ready real reason rebel rebuild recall receive recipe record recycle reduce",
  "reflect reform refuse region regret regular reject relax release relief rely remain",
  "remember remind remove render renew rent reopen repair repeat replace report require",
  "rescue resemble resist resource response result retire retreat return reunion reveal",
  "review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple",
  "risk ritual rival river road roast robot robust rocket romance roof rookie room rose",
  "rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness",
  "safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage",
  "save say scale scan scare scatter scene scheme school science scissors scorpion scout",
  "scrap screen script scrub sea search season seat second secret section security seed",
  "seek segment select sell seminar senior sense sentence series service session settle",
  "setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver",
  "shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side",
  "siege sight sign silent silk silly silver similar simple since sing siren sister situate",
  "six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide",
  "slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff",
  "snow soap soccer social sock soda soft solar soldier solid solution solve someone song",
  "soon sorry sort soul sound soup source south space spare spatial spawn speak special",
  "speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport",
  "spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs",
  "stamp stand start state stay steak steel stem step stereo stick still sting stock",
  "stomach stone stool story stove strategy street strike strong struggle student stuff",
  "stumble style subject submit subway success such sudden suffer sugar suggest suit summer",
  "sun sunny sunset super supply supreme sure surface surge surprise surround survey",
  "suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword",
  "symbol symptom syrup system table tackle tag tail talent talk tank tape target task",
  "taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme",
  "then theory there they thing this thought three thrive throw thumb thunder ticket tide",
  "tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe",
  "together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple",
  "torch tornado tortoise toss total tourist toward tower town toy track trade traffic",
  "tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger",
  "trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble",
  "tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly",
  "umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique",
  "unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset",
  "urban urge usage use used useful useless usual utility vacant vacuum vague valid valley",
  "valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb",
  "verify version very vessel veteran viable vibrant vicious victory video view village",
  "vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano",
  "volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp",
  "waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome",
  "west wet whale what wheat wheel when where whip whisper wide width wife wild will win",
  "window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood",
  "wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow",
  "you young youth zebra zero zone zoo",
];

export const BIP39_WORDLIST: readonly string[] = BIP39_WORD_CHUNKS.flatMap((chunk) =>
  chunk.split(" "),
);

export const BIP39_WORD_INDEX: ReadonlyMap<string, number> = new Map(
  BIP39_WORDLIST.map((word, index) => [word, index]),
);

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP: ReadonlyMap<string, number> = new Map(
  Array.from(BASE58_ALPHABET).map((ch, idx) => [ch, idx]),
);

/**
 * Order `n` of the secp256k1 elliptic curve group in big-endian bytes.
 * Valid private key scalars must satisfy `1 <= k < SECP256K1_N`.
 */
const SECP256K1_N_BYTES = Uint8Array.from([
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
  0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
]);

/**
 * Well-known public documentation and local devnet wallet keys/mnemonics that
 * teams may explicitly allowlist when scanning tutorials or test fixtures.
 */
export const KNOWN_DOCUMENTATION_WALLET_KEYS: readonly string[] = [
  // Canonical BIP-39 specification test vectors (all-zero entropy & examples)
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
  "legal winner thank year wave sausage worth useful legal winner thank yellow",
  "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
  "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
  // Hardhat / Anvil / Foundry default devnet mnemonic and accounts #0-#2
  "test test test test test test test test test test test junk",
  "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  // Bitcoin Wiki & Mastering Bitcoin WIF examples
  "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
  "5Kb8kLf9zgWQnogidDA76MzPL6TsZZY36hWXMssSzNydYXYB9KF",
  "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
  "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf",
];

export type WalletSecretFamilyId =
  "bip39-seed-phrase" | "ethereum-private-key" | "bitcoin-wif-private-key";

export interface WalletSecretMatch {
  familyId: WalletSecretFamilyId;
  familyName: string;
  severity: Severity;
  rawValue: string;
  startIndex: number;
  endIndex: number;
  metadata?: Record<string, unknown>;
}

export interface WalletDetectionOptions {
  filename?: string;
  customPlaceholders?: string[];
  walletAllowlist?: string[];
  allowDocExamples?: boolean;
}

const WALLET_KEY_CONTEXT_REGEX =
  /\b(?:eth(?:er|ereum)?|wallet|priv(?:ate)?[_-]?key|privkey|privateKey|signer|deployer|secp256k1|ethers|viem|web3|hd[_-]?wallet|signing[_-]?key|signingKey|secret[_-]?key|secretKey|keystore|mnemonic|foundry|hardhat|anvil|account|fromPrivateKey|from_key|privateKeyToAccount|pk)\b/i;

const WALLET_FILENAME_CONTEXT_REGEX = /(?:wallet|keystore|signer|deployer|mnemonic|\.env(?:\.|$))/i;

const HASH_OR_TX_CONTEXT_REGEX =
  /\b(?:tx[_-]?hash|transaction[_-]?hash|block[_-]?hash|sha(?:256|512)?|keccak(?:256)?|merkle|digest|checksum|topic\d*|bytecode|code[_-]?hash|fingerprint|hmac|signature|commit(?:_?sha)?|cid|content[_-]?hash)\b/i;

function computeSha256(bytes: Uint8Array): Buffer {
  return createHash("sha256").update(bytes).digest();
}

function computeDoubleSha256(bytes: Uint8Array): Buffer {
  return computeSha256(computeSha256(bytes));
}

function isValidSecp256k1Scalar(keyBytes: Uint8Array): boolean {
  if (keyBytes.length !== 32) return false;
  let nonZero = false;
  for (let i = 0; i < 32; i++) {
    if (keyBytes[i] !== 0) {
      nonZero = true;
      break;
    }
  }
  if (!nonZero) return false;

  for (let i = 0; i < 32; i++) {
    if (keyBytes[i] < SECP256K1_N_BYTES[i]) return true;
    if (keyBytes[i] > SECP256K1_N_BYTES[i]) return false;
  }
  return false; // Equal to group order n -> invalid
}

function hexEntropy(hex: string): number {
  const lower = hex.toLowerCase();
  const counts = new Map<string, number>();
  for (const ch of lower) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / lower.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isRepetitiveHexPattern(hex: string): boolean {
  const lower = hex.toLowerCase();
  // Detect repeated cycles of length 1, 2, 4, 8, or 16 (e.g. 0123456789abcdef...)
  for (const period of [1, 2, 4, 8, 16]) {
    const unit = lower.slice(0, period);
    if (unit.repeat(lower.length / period) === lower) {
      return true;
    }
  }
  return false;
}

function normalizeAllowlistCandidate(value: string): string {
  const trimmed = value.trim();
  if (/^(?:0x)?[0-9a-fA-F]{64}$/.test(trimmed)) {
    return trimmed.replace(/^0x/i, "").toLowerCase();
  }
  if (trimmed.includes(" ")) {
    return trimmed.replace(/\s+/g, " ").toLowerCase();
  }
  return trimmed;
}

/**
 * Checks whether a candidate wallet secret matches the custom allowlist,
 * custom placeholders, or (when enabled) known documentation example keys.
 */
export function isAllowlistedWalletSecret(
  candidate: string,
  options: WalletDetectionOptions = {},
): boolean {
  const normalizedCandidate = normalizeAllowlistCandidate(candidate);
  const lowerCandidate = normalizedCandidate.toLowerCase();
  const entries = [
    ...(options.customPlaceholders ?? []),
    ...(options.walletAllowlist ?? []),
    ...(options.allowDocExamples ? KNOWN_DOCUMENTATION_WALLET_KEYS : []),
  ];

  for (const entry of entries) {
    if (!entry) continue;
    const normEntry = normalizeAllowlistCandidate(entry);
    if (!normEntry) continue;
    if (normEntry === normalizedCandidate || normEntry.toLowerCase() === lowerCandidate) {
      return true;
    }
    if (normEntry.length >= 6 && lowerCandidate.includes(normEntry.toLowerCase())) {
      return true;
    }
  }

  return false;
}

/**
 * Validates a BIP-39 mnemonic phrase.
 * Enforces strictly 12-word (128-bit entropy + 4-bit checksum) or 24-word
 * (256-bit entropy + 8-bit checksum) word counts, canonical wordlist membership,
 * and SHA-256 checksum bits.
 */
export function validateBip39Mnemonic(phrase: string): {
  valid: boolean;
  wordCount?: 12 | 24;
  normalized?: string;
} {
  if (!phrase || typeof phrase !== "string") {
    return { valid: false };
  }
  const trimmed = phrase.trim();
  if (!trimmed) return { valid: false };

  const words = trimmed.split(/\s+/);
  if (words.length !== 12 && words.length !== 24) {
    return { valid: false };
  }

  const indices: number[] = [];
  for (const word of words) {
    if (!/^[a-z]{3,8}$/.test(word)) {
      return { valid: false };
    }
    const idx = BIP39_WORD_INDEX.get(word);
    if (idx === undefined) {
      return { valid: false };
    }
    indices.push(idx);
  }

  const csLen = words.length === 12 ? 4 : 8;
  const entLen = words.length * 11 - csLen;
  const entropy = new Uint8Array(entLen / 8);

  let bitPos = 0;
  let actualChecksum = 0;
  for (const idx of indices) {
    for (let bit = 10; bit >= 0; bit--) {
      const val = (idx >> bit) & 1;
      if (bitPos < entLen) {
        if (val === 1) {
          entropy[bitPos >> 3] |= 1 << (7 - (bitPos & 7));
        }
      } else {
        actualChecksum = (actualChecksum << 1) | val;
      }
      bitPos++;
    }
  }

  const digest = computeSha256(entropy);
  const expectedChecksum = csLen === 4 ? (digest[0] >>> 4) & 0x0f : digest[0] & 0xff;

  if (actualChecksum !== expectedChecksum) {
    return { valid: false };
  }

  return {
    valid: true,
    wordCount: words.length as 12 | 24,
    normalized: words.join(" "),
  };
}

export function isValidBip39Mnemonic(phrase: string): boolean {
  return validateBip39Mnemonic(phrase).valid;
}

function decodeBase58(encoded: string): Uint8Array | null {
  if (!encoded) return null;
  const bytes: number[] = [0];

  for (const ch of encoded) {
    const value = BASE58_MAP.get(ch);
    if (value === undefined) return null;

    let carry = value;
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58;
      bytes[j] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }

  let leadingZeros = 0;
  for (const ch of encoded) {
    if (ch === "1") leadingZeros++;
    else break;
  }

  const result = new Uint8Array(leadingZeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    result[result.length - 1 - i] = bytes[i];
  }
  return result;
}

/**
 * Validates a Bitcoin Wallet Import Format (WIF) private key with Base58Check
 * double-SHA256 checksum and secp256k1 scalar bounds verification.
 */
export function isValidBitcoinWif(candidate: string): boolean {
  if (!candidate || typeof candidate !== "string") return false;
  const trimmed = candidate.trim();

  const isMainnetUncompressed = /^5[1-9A-HJ-NP-Za-km-z]{50}$/.test(trimmed);
  const isMainnetCompressed = /^[KL][1-9A-HJ-NP-Za-km-z]{51}$/.test(trimmed);
  const isTestnetUncompressed = /^9[1-9A-HJ-NP-Za-km-z]{50}$/.test(trimmed);
  const isTestnetCompressed = /^c[1-9A-HJ-NP-Za-km-z]{51}$/.test(trimmed);

  if (
    !isMainnetUncompressed &&
    !isMainnetCompressed &&
    !isTestnetUncompressed &&
    !isTestnetCompressed
  ) {
    return false;
  }

  const decoded = decodeBase58(trimmed);
  if (!decoded) return false;

  const isCompressed = isMainnetCompressed || isTestnetCompressed;
  const expectedLength = isCompressed ? 38 : 37;
  if (decoded.length !== expectedLength) return false;

  const expectedVersion = isMainnetUncompressed || isMainnetCompressed ? 0x80 : 0xef;
  if (decoded[0] !== expectedVersion) return false;

  if (isCompressed && decoded[33] !== 0x01) {
    return false;
  }

  const payload = decoded.subarray(0, decoded.length - 4);
  const checksum = decoded.subarray(decoded.length - 4);
  const hash = computeDoubleSha256(payload);

  for (let i = 0; i < 4; i++) {
    if (hash[i] !== checksum[i]) return false;
  }

  const keyBytes = decoded.subarray(1, 33);
  return isValidSecp256k1Scalar(keyBytes);
}

/**
 * Validates whether a hex string (with or without `0x` prefix) represents a
 * valid secp256k1 Ethereum private key scalar (`1 <= k < n`) with non-trivial entropy.
 */
export function isValidEthereumPrivateKey(candidate: string): boolean {
  if (!candidate || typeof candidate !== "string") return false;
  const trimmed = candidate.trim();
  const match = /^(?:0x)?([0-9a-fA-F]{64})$/.exec(trimmed);
  if (!match) return false;

  const hex = match[1];
  if (isRepetitiveHexPattern(hex)) return false;
  if (hexEntropy(hex) < 3.0) return false;

  const keyBytes = Uint8Array.from(Buffer.from(hex, "hex"));
  return isValidSecp256k1Scalar(keyBytes);
}

/**
 * Finds valid 12- and 24-word BIP-39 mnemonic phrases inside a text line.
 * Evaluates maximal contiguous runs of BIP-39 words so invalid lengths (e.g. 13 or 15 words)
 * do not falsely match a 12-word sub-window.
 */
export function findBip39MnemonicsInText(text: string): Array<{
  phrase: string;
  wordCount: 12 | 24;
  startIndex: number;
  endIndex: number;
}> {
  if (!text) return [];
  const results: Array<{
    phrase: string;
    wordCount: 12 | 24;
    startIndex: number;
    endIndex: number;
  }> = [];

  // Match contiguous space/tab-separated lowercase word tokens bounded by delimiters
  const runRegex = /(?:^|[\s"'`(=:,\[\{#])([a-z]{3,8}(?:[ \t]+[a-z]{3,8})+)(?=$|[\s"'`):,;\]\}#])/g;
  let match: RegExpExecArray | null;

  while ((match = runRegex.exec(text)) !== null) {
    const fullRun = match[1];
    const runStart = match.index + (match[0].length - fullRun.length);

    // Split run into maximal sub-runs of valid BIP-39 words
    const tokenRegex = /[a-z]+/g;
    let tok: RegExpExecArray | null;
    let group: Array<{ word: string; start: number; end: number }> = [];

    const flushGroup = () => {
      if (group.length === 12 || group.length === 24) {
        const start = runStart + group[0].start;
        const end = runStart + group[group.length - 1].end;
        const slice = text.slice(start, end);
        const validation = validateBip39Mnemonic(slice);
        if (validation.valid && validation.wordCount) {
          results.push({
            phrase: slice,
            wordCount: validation.wordCount,
            startIndex: start,
            endIndex: end,
          });
        }
      }
      group = [];
    };

    while ((tok = tokenRegex.exec(fullRun)) !== null) {
      const word = tok[0];
      if (BIP39_WORD_INDEX.has(word)) {
        group.push({
          word,
          start: tok.index,
          end: tok.index + word.length,
        });
      } else {
        flushGroup();
      }
    }
    flushGroup();
  }

  return results;
}

/**
 * Finds valid Bitcoin WIF private keys inside a text string.
 */
export function findBitcoinWifsInText(text: string): Array<{
  wif: string;
  startIndex: number;
  endIndex: number;
}> {
  if (!text) return [];
  const results: Array<{ wif: string; startIndex: number; endIndex: number }> = [];
  const pattern = /\b(?:[59][1-9A-HJ-NP-Za-km-z]{50}|[KLc][1-9A-HJ-NP-Za-km-z]{51})\b/g;

  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    const candidate = match[0];
    if (isValidBitcoinWif(candidate)) {
      results.push({
        wif: candidate,
        startIndex: match.index,
        endIndex: match.index + candidate.length,
      });
    }
  }
  return results;
}

/**
 * Finds Ethereum secp256k1 private keys in a line of code or config, requiring
 * private-key/wallet context (or `0x` literal without hash/digest context) to
 * avoid flagging SHA-256 digests, commit SHAs, or transaction hashes.
 */
export function findEthereumPrivateKeysInText(
  text: string,
  options: Pick<WalletDetectionOptions, "filename"> = {},
): Array<{ key: string; startIndex: number; endIndex: number }> {
  if (!text) return [];
  const results: Array<{ key: string; startIndex: number; endIndex: number }> = [];

  const hasWalletContext =
    WALLET_KEY_CONTEXT_REGEX.test(text) ||
    (options.filename ? WALLET_FILENAME_CONTEXT_REGEX.test(options.filename) : false);
  const hasHashOrTxContext = HASH_OR_TX_CONTEXT_REGEX.test(text);

  const hexPattern = /\b(0x[0-9a-fA-F]{64}|[0-9a-fA-F]{64})\b/g;
  let match: RegExpExecArray | null;

  while ((match = hexPattern.exec(text)) !== null) {
    const candidate = match[1];
    // Reject tokens glued onto prefixed secrets (e.g. whsec_..., sft_..., sha256-...)
    if (match.index > 0) {
      const prevChar = text[match.index - 1];
      if (prevChar === "_" || prevChar === "-") continue;
    }

    const has0x = /^0x/i.test(candidate);
    if (!has0x && !hasWalletContext) continue;
    if (hasHashOrTxContext && !hasWalletContext) continue;

    if (isValidEthereumPrivateKey(candidate)) {
      results.push({
        key: candidate,
        startIndex: match.index,
        endIndex: match.index + candidate.length,
      });
    }
  }

  return results;
}

/**
 * Formats a compact masked value for secret scanner findings (max 4 leading chars).
 */
export function maskWalletSecretValue(secret: string): string {
  if (!secret) return "";
  if (secret.includes(" ")) {
    // Multi-word BIP-39 phrase: show at most 4 chars of the first word only.
    const prefix = secret.trim().slice(0, 4);
    return `${prefix}...[BIP39_MASKED]`;
  }
  if (/^0x/i.test(secret)) {
    return `${secret.slice(0, 6)}...${secret.slice(-4)}`;
  }
  const prefix = secret.slice(0, Math.min(4, secret.length));
  return `${prefix}...${secret.slice(-4)}`;
}

/**
 * Detects allowlist-filtered wallet secrets in a single source or diff line.
 */
export function detectWalletSecretsInLine(
  line: string,
  options: WalletDetectionOptions = {},
): WalletSecretMatch[] {
  if (!line) return [];
  const matches: WalletSecretMatch[] = [];

  for (const item of findBip39MnemonicsInText(line)) {
    if (isAllowlistedWalletSecret(item.phrase, options)) continue;
    matches.push({
      familyId: "bip39-seed-phrase",
      familyName: `BIP-39 ${item.wordCount}-Word Recovery Phrase`,
      severity: "CRITICAL",
      rawValue: item.phrase,
      startIndex: item.startIndex,
      endIndex: item.endIndex,
      metadata: { wordCount: item.wordCount },
    });
  }

  for (const item of findBitcoinWifsInText(line)) {
    if (isAllowlistedWalletSecret(item.wif, options)) continue;
    matches.push({
      familyId: "bitcoin-wif-private-key",
      familyName: "Bitcoin WIF Private Key",
      severity: "CRITICAL",
      rawValue: item.wif,
      startIndex: item.startIndex,
      endIndex: item.endIndex,
    });
  }

  for (const item of findEthereumPrivateKeysInText(line, { filename: options.filename })) {
    if (isAllowlistedWalletSecret(item.key, options)) continue;
    matches.push({
      familyId: "ethereum-private-key",
      familyName: "Ethereum Private Key",
      severity: "CRITICAL",
      rawValue: item.key,
      startIndex: item.startIndex,
      endIndex: item.endIndex,
    });
  }

  return matches;
}

/**
 * Redacts BIP-39 phrases, Bitcoin WIF keys, and contextual/0x Ethereum private keys
 * from free-form text (snippets, comments, logs, or LLM output).
 */
export function maskWalletSecretsInText(
  text: string,
  placeholder: string = DEFAULT_REDACTION_PLACEHOLDER,
): string {
  if (!text) return text;
  const lines = text.split("\n");

  const maskedLines = lines.map((line) => {
    let out = line;
    const replacements: Array<{ start: number; end: number }> = [];

    for (const m of findBip39MnemonicsInText(line)) {
      replacements.push({ start: m.startIndex, end: m.endIndex });
    }
    for (const m of findBitcoinWifsInText(line)) {
      replacements.push({ start: m.startIndex, end: m.endIndex });
    }
    for (const m of findEthereumPrivateKeysInText(line)) {
      replacements.push({ start: m.startIndex, end: m.endIndex });
    }

    if (replacements.length === 0) return out;

    // Sort reverse by startIndex and merge overlaps so splicing indices remain exact.
    replacements.sort((a, b) => b.start - a.start || b.end - a.end);
    let lastStart = Number.POSITIVE_INFINITY;
    for (const span of replacements) {
      const end = Math.min(span.end, lastStart);
      if (span.start < end) {
        out = out.slice(0, span.start) + placeholder + out.slice(end);
        lastStart = span.start;
      }
    }
    return out;
  });

  return maskedLines.join("\n");
}
