// 算法回归测试：node test.mjs
import { createRequire } from 'node:module';
import assert from 'node:assert';
import crypto from 'node:crypto';

const require = createRequire(import.meta.url);
const {
  bjxEncode, bjxDecode, cvEncode, cvDecode,
  foyueEncodeBody, foyueDecodeBody, tryDecodeAny, TYPES,
  aesCbcEncrypt, aesCbcDecrypt,
  completeMagnetHead, isBareMagnetHash, applyMagnetHead, encodeAny,
  shouldAnnotateBareHash, findMagnetHits,
} = require('./cipher-decoder.user.js');

let passed = 0;
function ok(name, fn) {
  fn();
  passed++;
  console.log('ok -', name);
}

// ---------- 百家姓暗号 ----------
ok('百家姓 已知向量', () => {
  const plain = 'https://sleazyfork.org/zh-CN/scripts/453300';
  const code = '秦魏魏曹金竺姚姚金吕韩褚喻邹杨孔华何薛孔华朱姚喻秦伍窦韦姚金蒋华尤曹魏金姚周吴李李赵赵';
  assert.equal(bjxEncode(plain), code);
  assert.equal(bjxDecode(code), plain);
});

ok('百家姓 往返（磁力/ed2k/表外字符）', () => {
  for (const s of [
    'magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567',
    'ed2k://|file|test.mkv|123456|0123456789abcdef0123456789abcdef|/',
    'https://example.com/a_b-c.d?x=1&y=2#frag',
  ]) {
    assert.equal(bjxDecode(bjxEncode(s)), s);
  }
  // @ ~ 表外字符 percent 转义，与 bjxah.com 一致（解码保留 %XX）
  assert.equal(bjxDecode(bjxEncode('a@b~c')), 'a%40b%7Ec');
});

// ---------- 核心价值观（sym233 原版） ----------
// 手算向量推导：
// "A" 的 UTF-8 hex = 41；hex 位 4、1 均 <10，duo=[4,1]；
// 词表下标 4=自由、1=民主，故 encode("A") = 自由民主（确定性，无随机分支）。
// "中" 的 UTF-8 hex = E4B8AD；取随机分支全走 [10, n-10] 时
// duo=[10,4, 4, 10,1, 8, 10,0, 10,3]
//   -> 诚信 自由 自由 诚信 民主 爱国 诚信 富强 诚信 和谐，解码应还原为 中。
ok('核心价值观 手算向量', () => {
  assert.equal(cvEncode('A'), '自由民主');
  assert.equal(cvDecode('自由民主'), 'A');
  assert.equal(
    cvDecode('诚信自由自由诚信民主爱国诚信富强诚信和谐'),
    '中',
  );
});

ok('核心价值观 往返（中英文/链接）', () => {
  for (const s of [
    'hello world',
    '你好，世界！',
    'https://sleazyfork.org/zh-CN/scripts/453300',
    'magnet:?xt=urn:btih:abcdef0123456789',
    '混合 Mixed 123 !@#',
  ]) {
    assert.equal(cvDecode(cvEncode(s)), s);
  }
});

ok('核心价值观 误报控制（无效 UTF-8 抛错）', () => {
  // duo=[15? 不存在] 用词表词拼出非法 hex 序列：诚信=10 后跟和谐=3 -> 13 合法；
  // 友善=11 后跟富强=0 -> 6 不在 10..15，应抛错
  assert.throws(() => cvDecode('友善富强'));
  assert.throws(() => cvDecode('富强民主文明')); // hex 长度奇数
});

// ---------- AES 纯 JS 与 Node crypto 对照 ----------
ok('AES-256-CBC 与 node:crypto 互通', () => {
  const key = new TextEncoder().encode('XDXDtudou@KeyFansClub^_^Encode!!');
  const iv = new TextEncoder().encode('Potato@Key@_@=_=');
  const data = new TextEncoder().encode('hello aes-256-cbc 纯JS实现');
  const mine = aesCbcEncrypt(data, key, iv);
  const decipher = crypto.createDecipheriv('aes-256-cbc', Buffer.from(key), Buffer.from(iv));
  const ref = Buffer.concat([decipher.update(Buffer.from(mine)), decipher.final()]);
  assert.equal(ref.toString('utf8'), 'hello aes-256-cbc 纯JS实现');
  const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from(key), Buffer.from(iv));
  const refCipher = Buffer.concat([cipher.update(Buffer.from(data)), cipher.final()]);
  assert.deepEqual(Buffer.from(aesCbcDecrypt(new Uint8Array(refCipher), key, iv)), Buffer.from(data));
});

ok('AES-256 FIPS-197 标准向量', () => {
  const key = Uint8Array.from({ length: 32 }, (_, i) => i);
  const pt = Uint8Array.from({ length: 16 }, (_, i) => i * 0x11);
  const ct = aesCbcEncrypt(pt, key, new Uint8Array(16));
  assert.equal(Buffer.from(ct.slice(0, 16)).toString('hex'),
    '8ea2b7ca516745bfeafc49904b496089');
});

// ---------- 佛曰 V1 ----------
ok('佛曰 已知样本解密', () => {
  const body = '梵依沙若罰怖諳羅怯大罰波除諳室若若奢伽涅怯究皤苦冥逝冥曳麼梵咒離除奢咒梵夷有怯神倒所滅俱孕盡等呐佛';
  const plain = foyueDecodeBody(body);
  console.log('   样本明文:', plain);
  assert.equal(plain, 'test测试测试测试');
});

ok('佛曰 往返（中英文/链接）', () => {
  for (const s of [
    'hello',
    '你好，世界',
    'https://sleazyfork.org/zh-CN/scripts/453300',
    'magnet:?xt=urn:btih:0123456789abcdef',
    'a',
    '长文本'.repeat(50),
  ]) {
    assert.equal(foyueDecodeBody(foyueEncodeBody(s)), s);
    assert.equal(TYPES.foyue.decode(TYPES.foyue.encode(s)), s);
  }
});

// ---------- 自动判型 ----------
ok('自动判型', () => {
  assert.deepEqual(
    tryDecodeAny('秦魏魏曹金竺姚姚金吕韩褚喻邹杨孔华何薛孔华朱姚喻秦伍窦韦姚金蒋华尤曹魏金姚周吴李李赵赵'),
    { type: 'bjx', plain: 'https://sleazyfork.org/zh-CN/scripts/453300' },
  );
  assert.equal(tryDecodeAny(cvEncode('https://example.com')).type, 'cv');
  assert.equal(tryDecodeAny(TYPES.foyue.encode('测试')).plain, '测试');
  assert.deepEqual(tryDecodeAny('如是我闻：謹穆僧室藝瑟彌提'), { type: 'foyue2', plain: null });
  assert.equal(tryDecodeAny('这是一段普通中文文本，没有密文。'), null);
});

// ---------- 磁力火车头补全 ----------
const HASH40 = '0123456789abcdef0123456789abcdef01234567';
const HASH64 = '0123456789abcdef'.repeat(4);
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // 32 位 Base32

ok('火车头补全 三类裸哈希', () => {
  assert.equal(completeMagnetHead(HASH40), 'magnet:?xt=urn:btih:' + HASH40);
  assert.equal(completeMagnetHead(HASH40.toUpperCase()), 'magnet:?xt=urn:btih:' + HASH40);
  assert.equal(completeMagnetHead(B32), 'magnet:?xt=urn:btih:' + B32);
  assert.equal(completeMagnetHead(B32.toLowerCase()), 'magnet:?xt=urn:btih:' + B32);
  assert.equal(completeMagnetHead(HASH64), 'magnet:?xt=urn:btmh:1220' + HASH64);
  assert.equal(completeMagnetHead(HASH64.toUpperCase()), 'magnet:?xt=urn:btmh:1220' + HASH64);
  // urn:btih: / btih: 前缀形
  assert.equal(completeMagnetHead('urn:btih:' + HASH40), 'magnet:?xt=urn:btih:' + HASH40);
  assert.equal(completeMagnetHead('btih:' + B32), 'magnet:?xt=urn:btih:' + B32);
  // 非哈希不补
  assert.equal(completeMagnetHead('https://example.com'), null);
  assert.equal(completeMagnetHead('magnet:?xt=urn:btih:' + HASH40), null);
  assert.equal(completeMagnetHead(HASH40.slice(1)), null);
  assert.equal(isBareMagnetHash(HASH40), true);
  assert.equal(applyMagnetHead('普通文本'), '普通文本');
  assert.equal(applyMagnetHead('  ' + HASH40 + ' '), 'magnet:?xt=urn:btih:' + HASH40);
});

ok('解密结果为裸哈希时补全（百家姓/核心价值观/佛曰）', () => {
  // 发布者只加密了裸哈希、没带火车头：解开自动补全
  assert.deepEqual(tryDecodeAny(bjxEncode(HASH40)),
    { type: 'bjx', plain: 'magnet:?xt=urn:btih:' + HASH40 });
  assert.equal(tryDecodeAny(cvEncode(B32)).plain, 'magnet:?xt=urn:btih:' + B32);
  assert.equal(tryDecodeAny(TYPES.foyue.encode(HASH64)).plain,
    'magnet:?xt=urn:btmh:1220' + HASH64);
});

ok('加密裸哈希时先补火车头再加密', () => {
  assert.equal(bjxDecode(encodeAny('bjx', HASH40)), 'magnet:?xt=urn:btih:' + HASH40);
  assert.equal(cvDecode(encodeAny('cv', B32)), 'magnet:?xt=urn:btih:' + B32);
  // 非哈希输入不受影响
  assert.equal(bjxDecode(encodeAny('bjx', 'https://example.com')), 'https://example.com');
});

ok('页面裸哈希误报控制', () => {
  // 整段独立成词 -> 标注
  assert.equal(shouldAnnotateBareHash(HASH40, HASH40), true);
  assert.equal(findMagnetHits(HASH40).length, 1);
  // 上下文含磁力词 -> 标注
  assert.equal(findMagnetHits('磁力：' + HASH40 + ' 拿走不谢').length, 1);
  assert.equal(findMagnetHits('种子哈希 ' + HASH64).length, 1);
  // 无上下文的 SHA1 形串（普通文章里提校验码）-> 不标注
  assert.equal(findMagnetHits('文件校验值是 ' + HASH40 + ' 请核对').length, 0);
  assert.equal(findMagnetHits('commit ' + HASH40 + ' fixed bug').length, 0);
  // 纯数字串 / 纯字母串 -> 不标注（即使有磁力上下文）
  assert.equal(findMagnetHits('磁力：' + '1'.repeat(40)).length, 0);
  assert.equal(findMagnetHits('磁力：' + 'a'.repeat(40)).length, 0);
  assert.equal(shouldAnnotateBareHash('1'.repeat(40), '1'.repeat(40)), false);
  // 嵌在更长串里（前后连着字母数字）-> 不标注
  assert.equal(findMagnetHits('磁力 x' + HASH40 + 'y').length, 0);
  // 标注时 plain 为补全后的完整磁力
  const hits = findMagnetHits('下载：' + B32);
  assert.equal(hits[0].kind, 'bare-hash');
  assert.equal(hits[0].plain, 'magnet:?xt=urn:btih:' + B32);
});

ok('明文完整磁力检测', () => {
  const magnet = 'magnet:?xt=urn:btih:' + HASH40 + '&dn=test.mkv&tr=udp%3A%2F%2Ftracker.example%3A80';
  const hits = findMagnetHits('链接 ' + magnet + '。');
  assert.equal(hits.length, 1);
  assert.equal(hits[0].kind, 'magnet');
  assert.equal(hits[0].plain, magnet); // 尾随中文句号不算入
  // 磁力内部的哈希不重复命中
  assert.equal(findMagnetHits(magnet).length, 1);
  // btmh v2
  assert.equal(findMagnetHits('magnet:?xt=urn:btmh:1220' + HASH64)[0].kind, 'magnet');
});


console.log(`\n全部 ${passed} 组测试通过`);
