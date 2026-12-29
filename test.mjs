// 算法回归测试：node test.mjs
import { createRequire } from 'node:module';
import assert from 'node:assert';
import crypto from 'node:crypto';

const require = createRequire(import.meta.url);
const {
  bjxEncode, bjxDecode, cvEncode, cvDecode,
  foyueEncodeBody, foyueDecodeBody, foyue2EncodeBody, foyue2DecodeBody,
  takuronEncodeBody, takuronDecodeBody, md5Bytes, tryDecodeAny, TYPES,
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
  assert.deepEqual(tryDecodeAny('如是我闻：謹穆僧室藝瑟彌提'), { type: 'foyue2', plain: null }); // 截断密文失败态
  assert.equal(tryDecodeAny('这是一段普通中文文本，没有密文。'), null);
});

// ---------- 磁力火车头补全 ----------
const HASH40 = '0123456789abcdef0123456789abcdef01234567';
const HASH64 = '0123456789abcdef'.repeat(4);
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // 32 位 Base32

// ---------- 如是我闻 V2 ----------
ok('如是我闻 已知样本解密（playGitboy/YuFoLunChan）', () => {
  const body = '名西三陵帝焰数诵诸山众參哈瑟倒陰捨劫奉惜逝定雙月奉倒放足即闍重号貧老诵夷經友利普过孕北至花令藐灯害蒙能羅福羅夢开雙禮琉德护慈積寫阿璃度戏便通故西故敬于瑟行雙知宇信在礙哈数及息闍殺陵游盧槃药諦慈灯究幽灯豆急彌貧豆親诵梭量树琉敬精者楞来西陰根五消夢众羅持造彌六师彌怖精僧璃夫薩竟祖方夢訶橋經文路困如牟憐急尼念忧戏輸教乾楞能敬告树来楞殊倒哈在紛除亿茶涅根輸持麼阿空瑟稳住濟号他方牟月息盡即来通貧竟怖如槃精老盡恤及游薩戏师毒兄宝下行普鄉释下告劫惜进施盡豆告心蒙紛信胜东蒙求帝金量礙故弟帝普劫夜利除積众老陀告沙師尊尼捨惜三依老蒙守精于排族祖在师利寫首念凉梭妙經栗穆愛憐孝粟尊醯造解住時刚槃宗解牟息在量下恐教众智焰便醯除寂想虚中顛老弥诸持山諦月真羅陵普槃下遠涅能开息灯和楞族根羅宝戒药印困求及想月涅能进至贤金難殊毘瑟六毘捨薩槃族施帝遠念众胜夜夢各万息尊薩山哈多皂诵盡药北及雙栗师幽持牟尼隸姪遠住孕寂以舍精花羅界去住勒排困多閦呼皂難于焰以栗婦愛闍多安逝告槃藐矜竟孕彌弟多者精师寡寫故璃舍各亦方特路茶豆積梭求号栗怖夷凉在顛豆胜住虚解鄉姪利琉三槃以舍劫鄉陀室普焰于鄉依朋故能劫通';
  const plain = foyue2DecodeBody(body);
  assert.equal(plain.length, 1024);
  assert.match(plain, /^[0-9A-F]+$/);
  assert.ok(plain.startsWith('523156615245644E536C564856544E565130354B'));
  assert.equal(tryDecodeAny('如是我闻：' + body).type, 'foyue2');
});

ok('如是我闻 往返（中英文/emoji/链接/长文本）', () => {
  for (const s of [
    'test测试测试测试',
    'hello 😀 emoji 与佛论禅',
    'https://sleazyfork.org/zh-CN/scripts/613358',
    'magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567',
    '长文本'.repeat(200),
    'a',
  ]) {
    assert.equal(foyue2DecodeBody(foyue2EncodeBody(s)), s);
    assert.equal(TYPES.foyue2.decode(TYPES.foyue2.encode(s)), s);
  }
  assert.throws(() => foyue2EncodeBody(''));
});

// ---------- 佛又曰（Takuron）/ 佛曰加密版 ----------
ok('MD5 标准向量', () => {
  assert.equal(Buffer.from(md5Bytes(new TextEncoder().encode('abc'))).toString('hex'),
    '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(Buffer.from(md5Bytes(new Uint8Array(0))).toString('hex'),
    'd41d8cd98f00b204e9800998ecf8427e');
});

ok('佛又曰 已知样本解密（dsh-buddha README，默认口令）', () => {
  // 该样本实际明文为 42（与仓库 README 示例文案不符，算法以此为准）
  const body = '栗摩阇陀萨驮尼佛舍曳皤呼娑皤伊曳伊穆皤谨喝烁羯唵穆栗埵孕嚧提唎栗栗漫';
  assert.equal(takuronDecodeBody(body), '42');
  assert.deepEqual(tryDecodeAny('佛又曰：' + body), { type: 'foyouyue', plain: '42' });
});

ok('佛曰加密版 已知样本解密（自定义口令 ncvt，CTF 博客样本）', () => {
  const body = '楞夜度唵咩沙佛度伊埵孕苏蒙羯谨悉喝悉输皤伊嚧提佛唎怛地醯穆摩娑罚参尼钵娑唎阿吉喝迦萨阿墀输吉南嚧埵烁沙罚数那孕诃利陀数栗写皤沙陀佛唎利伽嚧谨喝埵呼沙楞伊谨伽悉唎豆伊夜夜醯吉怛遮驮孕唵曳曳陀佛输哆羯哆陀尼穆婆地输室谨诃遮罚钵哆羯夜伊苏唵利怛怛楞耶数利啰烁他陀烁俱俱数阇呼驮遮佛数栗夜伽埵阇地哆遮阿阇他吉摩尼喝地钵舍吉室唵舍遮罚地谨钵豆摩啰穆钵菩皤楞佛那遮度舍咩嚧摩数悉阿夜钵摩唎舍迦喝咩婆羯数耶伽穆写醯伊穆耶喝唵孕苏伊帝南喝孕苏无耶栗他烁遮苏夜栗墀写伽烁伊墀那沙豆尼谨无钵地写数蒙啰唵舍罚婆孕诃卢他伊无吉萨无迦萨尼迦菩数吉婆钵迦菩羯遮嚧埵苏醯咩他他苏摩楞舍楞怛卢利沙墀帝参帝耶诃输啰怛阿伊孕驮阇萨蒙舍阿迦罚婆罚罚佛唎怛利舍醯无驮娑利帝摩娑墀唎阇怛栗阇夜婆参利摩呼尼哆唎度提南伽墀夜萨阿卢数楞输唵摩利唎帝烁怛写豆提豆怛娑咩卢参驮怛呼娑吉唵遮沙呼菩地豆提烁夜楞唎俱唵那埵尼孕参墀耶伽室写夜室写卢俱阇室哆他阿婆悉陀帝夜苏吉沙提唵佛烁伊写摩罚诃皤怛萨那吉伽室菩墀烁唎舍利无楞菩谨地提伽苏栗吉迦夜啰度度舍悉啰羯啰卢伊啰罚阇萨尼楞菩埵阇穆迦写哆阿唎卢菩怛钵地耶尼楞尼埵写驮诃吉遮罚娑夜皤数啰俱佛遮那呼舍嚧卢迦他皤悉哆南室呼驮蒙怛孕怛唵无帝萨南佛唵数怛数摩度摩伊罚漫漫';
  const plain = takuronDecodeBody(body, 'ncvt');
  assert.ok(plain.startsWith('&#48;&#120;&#51;'));
  // 默认口令解不开 -> 失败态（plain:null），不假装成功
  assert.deepEqual(tryDecodeAny('佛曰：' + body), { type: 'foyuex', plain: null });
});

ok('佛又曰/加密版 往返与判型', () => {
  for (const s of ['收到', 'hello 世界 😀', 'https://example.com', '长'.repeat(100)]) {
    assert.equal(TYPES.foyouyue.decode(TYPES.foyouyue.encode(s)), s);
    assert.equal(TYPES.foyuex.decode(TYPES.foyuex.encode(s)), s);
  }
  // 佛曰：前缀的加密版密文判型为 foyuex，不与原版 V1 混淆
  const x = TYPES.foyuex.encode('加密版测试');
  assert.deepEqual(tryDecodeAny(x), { type: 'foyuex', plain: '加密版测试' });
  // 自定义口令的佛又曰 -> 失败态
  const custom = '佛又曰：' + takuronEncodeBody('秘密', 'my-secret-key');
  assert.deepEqual(tryDecodeAny(custom), { type: 'foyouyue', plain: null });
  // 解密结果裸哈希补火车头（新格式同样适用）
  assert.equal(tryDecodeAny(TYPES.foyue2.encode(HASH40)).plain,
    'magnet:?xt=urn:btih:' + HASH40);
  assert.equal(tryDecodeAny(TYPES.foyouyue.encode(HASH40)).plain,
    'magnet:?xt=urn:btih:' + HASH40);
});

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
