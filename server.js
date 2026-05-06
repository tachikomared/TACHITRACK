const express = require('express');
const { readFileSync, existsSync } = require('fs');
const { join } = require('path');
const { lookup } = require('dns').promises;
const { parsePhoneNumberFromString } = require('libphonenumber-js');

// Load .env manually (no dotenv dependency needed)
try {
  const envPath = join(__dirname, '.env');
  if (existsSync(envPath)) {
    readFileSync(envPath, 'utf8').split('\n').forEach(line => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) return;
      const eq = trimmed.indexOf('=');
      if (eq === -1) return;
      const key = trimmed.substring(0, eq).trim();
      let val = trimmed.substring(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
      if (key && val && !process.env[key]) process.env[key] = val;
    });
    console.log('[.env] loaded');
  }
} catch (e) { console.log('[.env] skip:', e.message); }

const app = express();
const PORT = process.env.PORT || 3000;

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.json());

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36';

// Optional API keys - set via env vars in Vercel or local .env.
// Works without them, but MUCH better with them
const KEYS = {
  abuseipdb: process.env.ABUSEIPDB_KEY || '',       // abuseipdb.com/register вЂ” 1,000/day
  virustotal: process.env.VIRUSTOTAL_KEY || '',     // virustotal.com вЂ” 500/day
  etherscan: process.env.ETHERSCAN_KEY || '',       // etherscan.io вЂ” 5/sec
  numverify: process.env.NUMVERIFY_KEY || '',       // numverify.com вЂ” 100/month
  urlscan: process.env.URLSCAN_KEY || '',           // urlscan.io вЂ” unlimited
  securitytrails: process.env.SECURITYTRAILS_KEY || '', // securitytrails.com вЂ” 50/month
  hibp: process.env.HIBP_KEY || '',                 // haveibeenpwned.com вЂ” $3.95/mo for email breach lookups
  hunter: process.env.HUNTER_KEY || '',             // hunter.io вЂ” 25 req/mo free
  ipqs: process.env.IPQS_KEY || '',                 // ipqualityscore.com вЂ” 5,000/mo free
};
async function sf(url, opts = {}, ms = 12000) {
  const c = new AbortController(); const t = setTimeout(() => c.abort(), ms);
  try { const r = await fetch(url, { ...opts, signal: c.signal }); clearTimeout(t); return r; }
  catch (e) { clearTimeout(t); throw e; }
}
async function jget(url, ms) { const r = await sf(url, {}, ms); if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); }
async function tryJ(url, ms) { try { return await jget(url, ms); } catch { return null; } }

function cleanDomain(s) { return s.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0].split(':')[0].split('?')[0]; }
function rootDomain(s) {
  const d = cleanDomain(s);
  const multi = ['co.uk','co.jp','com.au','com.br','org.uk','vercel.app','netlify.app','herokuapp.com','github.io','pages.dev','workers.dev','fly.dev','railway.app','web.app','onrender.com','azurewebsites.net'];
  for (const t of multi) { if (d.endsWith('.' + t)) return d.split('.').slice(-(t.split('.').length + 1)).join('.'); }
  const p = d.split('.'); return p.length <= 2 ? d : p.slice(-2).join('.');
}

function isPrivateIp(ip) {
  if (!ip) return true;
  if (ip === '::1' || ip.toLowerCase().startsWith('fc') || ip.toLowerCase().startsWith('fd') || ip.toLowerCase().startsWith('fe80:')) return true;
  const v4 = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!v4) return false;
  const a = Number(v4[1]), b = Number(v4[2]);
  return a === 10 || a === 127 || a === 0 || a === 169 && b === 254 || a === 172 && b >= 16 && b <= 31 || a === 192 && b === 168;
}

async function canFetchPublicHost(domain) {
  try {
    const records = await lookup(domain, { all: true, verbatim: true });
    return records.length > 0 && records.every(r => !isPrivateIp(r.address));
  } catch {
    return false;
  }
}

// EVM chains
const CHAINS = {
  eth:{name:'Ethereum',rpc:['https://cloudflare-eth.com','https://eth.llamarpc.com','https://rpc.ankr.com/eth'],explorer:'https://etherscan.io',bs:'https://eth.blockscout.com',sym:'ETH'},
  base:{name:'Base',rpc:['https://mainnet.base.org','https://base.llamarpc.com','https://rpc.ankr.com/base'],explorer:'https://basescan.org',bs:'https://base.blockscout.com',sym:'ETH'},
  bsc:{name:'BNB Chain',rpc:['https://bsc-dataseed.binance.org','https://bsc-dataseed1.defibit.io','https://rpc.ankr.com/bsc'],explorer:'https://bscscan.com',bs:null,sym:'BNB'},
  arb:{name:'Arbitrum',rpc:['https://arb1.arbitrum.io/rpc','https://arbitrum.llamarpc.com'],explorer:'https://arbiscan.io',bs:'https://arbitrum.blockscout.com',sym:'ETH'},
  op:{name:'Optimism',rpc:['https://mainnet.optimism.io','https://optimism.llamarpc.com'],explorer:'https://optimistic.etherscan.io',bs:'https://optimism.blockscout.com',sym:'ETH'},
  polygon:{name:'Polygon',rpc:['https://polygon-rpc.com','https://rpc.ankr.com/polygon'],explorer:'https://polygonscan.com',bs:null,sym:'POL'},
  avax:{name:'Avalanche',rpc:['https://api.avax.network/ext/bc/C/rpc'],explorer:'https://snowscan.xyz',bs:null,sym:'AVAX'},
  blast:{name:'Blast',rpc:['https://rpc.blast.io'],explorer:'https://blastscan.io',bs:null,sym:'ETH'},
  linea:{name:'Linea',rpc:['https://rpc.linea.build'],explorer:'https://lineascan.build',bs:null,sym:'ETH'},
  scroll:{name:'Scroll',rpc:['https://rpc.scroll.io'],explorer:'https://scrollscan.com',bs:null,sym:'ETH'},
  zksync:{name:'zkSync Era',rpc:['https://mainnet.era.zksync.io'],explorer:'https://explorer.zksync.io',bs:'https://zksync.blockscout.com',sym:'ETH'},
  mantle:{name:'Mantle',rpc:['https://rpc.mantle.xyz'],explorer:'https://mantlescan.xyz',bs:null,sym:'MNT'},
  ftm:{name:'Fantom',rpc:['https://rpc.ftm.tools'],explorer:'https://ftmscan.com',bs:null,sym:'FTM'},
};
async function evmRpc(cid, method, params) {
  const ch = CHAINS[cid]; if (!ch) return null;
  for (const url of ch.rpc) {
    try { const r = await sf(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }, 8000); const d = await r.json(); if (d.result != null) return d.result; } catch {}
  }
  return null;
}

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// ADDRESS INTELLIGENCE DATABASE вЂ” scam/mixer/exchange labels
// Covers ETH/EVM (checksums not required, all lowercase compared)
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
const ADDRESS_INTEL = {
  // в•ђв•ђв•ђ MIXERS (high risk) в•ђв•ђв•ђ
  '0x8589427373d6d84e98730d7795d8f6f8731fda16': { label: 'Tornado Cash: 0.1 ETH', category: 'MIXER', risk: 'CRITICAL' },
  '0x722122df12d4e14e13ac3b6895a86e84145b6967': { label: 'Tornado Cash: Router', category: 'MIXER', risk: 'CRITICAL' },
  '0xdd4c48c0b24039969fc16d1cdf626eab821d3384': { label: 'Tornado Cash: 10 ETH', category: 'MIXER', risk: 'CRITICAL' },
  '0xd90e2f925da726b50c4ed8d0fb90ad053324f31b': { label: 'Tornado Cash: 100 ETH', category: 'MIXER', risk: 'CRITICAL' },
  '0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936': { label: 'Tornado Cash: 1 ETH', category: 'MIXER', risk: 'CRITICAL' },
  '0x910cbd523d972eb0a6f4cae4618ad62622b39dbf': { label: 'Tornado Cash: 10 ETH', category: 'MIXER', risk: 'CRITICAL' },
  '0xa160cdab225685da1d56aa342ad8841c3b53f291': { label: 'Tornado Cash: 100 ETH', category: 'MIXER', risk: 'CRITICAL' },
  '0xd4b88df4d29f5cedd6857912842cff3b20c8cfa3': { label: 'Tornado Cash: DAI 100K', category: 'MIXER', risk: 'CRITICAL' },
  '0x169ad27a470d064dede56a2d3ff727986b15d52b': { label: 'Tornado Cash: USDC 1K', category: 'MIXER', risk: 'CRITICAL' },
  '0x07687e702b410fa43f4cb4af7fa097918ffd2730': { label: 'Tornado Cash: USDT 1K', category: 'MIXER', risk: 'CRITICAL' },
  '0xfd8610d20aa15b7b2e3be39b396a1bc3516c7144': { label: 'Railgun: Proxy', category: 'MIXER', risk: 'HIGH' },

  // в•ђв•ђв•ђ CEX HOT WALLETS (destination for off-ramping) в•ђв•ђв•ђ
  '0x28c6c06298d514db089934071355e5743bf21d60': { label: 'Binance: Hot Wallet 14', category: 'EXCHANGE', risk: 'LOW' },
  '0x21a31ee1afc51d94c2efccaa2092ad1028285549': { label: 'Binance: Hot Wallet 15', category: 'EXCHANGE', risk: 'LOW' },
  '0xdfd5293d8e347dfe59e90efd55b2956a1343963d': { label: 'Binance: Hot Wallet 16', category: 'EXCHANGE', risk: 'LOW' },
  '0x56eddb7aa87536c09ccc2793473599fd21a8b17f': { label: 'Binance: Hot Wallet 17', category: 'EXCHANGE', risk: 'LOW' },
  '0x9696f59e4d72e237be84ffd425dcad154bf96976': { label: 'Binance: Hot Wallet 18', category: 'EXCHANGE', risk: 'LOW' },
  '0x4976a4a02f38326660d17bf34b431dc6e2eb2327': { label: 'Binance: Hot Wallet 20', category: 'EXCHANGE', risk: 'LOW' },
  '0xd551234ae421e3bcba99a0da6d736074f22192ff': { label: 'Binance 2', category: 'EXCHANGE', risk: 'LOW' },
  '0x564286362092d8e7936f0549571a803b203aaced': { label: 'Binance 3', category: 'EXCHANGE', risk: 'LOW' },
  '0x0681d8db095565fe8a346fa0277bffde9c0edbbf': { label: 'Binance 4', category: 'EXCHANGE', risk: 'LOW' },
  '0xfe9e8709d3215310075d67e3ed32a380ccf451c8': { label: 'Binance 5', category: 'EXCHANGE', risk: 'LOW' },
  '0x3f5ce5fbfe3e9af3971dd833d26ba9b5c936f0be': { label: 'Binance 7', category: 'EXCHANGE', risk: 'LOW' },
  '0xa7a7899d944fe658c4b0a1803bab2f490bd3849e': { label: 'Binance US', category: 'EXCHANGE', risk: 'LOW' },
  '0xa910f92acdaf488fa6ef02174fb86208ad7722ba': { label: 'Coinbase Custody', category: 'EXCHANGE', risk: 'LOW' },
  '0x71660c4005ba85c37ccec55d0c4493e66fe775d3': { label: 'Coinbase 1', category: 'EXCHANGE', risk: 'LOW' },
  '0x503828976d22510aad0201ac7ec88293211d23da': { label: 'Coinbase 2', category: 'EXCHANGE', risk: 'LOW' },
  '0xddfabcdc4d8ffc6d5beaf154f18b778f892a0740': { label: 'Coinbase 3', category: 'EXCHANGE', risk: 'LOW' },
  '0x3cd751e6b0078be393132286c442345e5dc49699': { label: 'Coinbase 4', category: 'EXCHANGE', risk: 'LOW' },
  '0xb5d85cbf7cb3ee0d56b3bb207d5fc4b82f43f511': { label: 'Coinbase 5', category: 'EXCHANGE', risk: 'LOW' },
  '0x77696bb39917c91a0c3908d577d5e322095425ca': { label: 'Coinbase 7', category: 'EXCHANGE', risk: 'LOW' },
  '0x7c195d981abfdc3ddecd2ca0fed0958430488e34': { label: 'Coinbase 10', category: 'EXCHANGE', risk: 'LOW' },
  '0xa090e606e30bd747d4e6245a1517ebe430f0057e': { label: 'Coinbase', category: 'EXCHANGE', risk: 'LOW' },
  '0x2faf487a4414fe77e2327f0bf4ae2a264a776ad2': { label: 'FTX Exchange (defunct)', category: 'EXCHANGE', risk: 'HIGH' },
  '0xc098b2a3aa256d2140208c3de6543aaef5cd3a94': { label: 'FTX 2 (defunct)', category: 'EXCHANGE', risk: 'HIGH' },
  '0x2b5634c42055806a59e9107ed44d43c426e58258': { label: 'Kucoin 1', category: 'EXCHANGE', risk: 'LOW' },
  '0x689c56aef474df92d44a1b70850f808488f9769c': { label: 'Kucoin 2', category: 'EXCHANGE', risk: 'LOW' },
  '0x0d0707963952f2fba59dd06f2b425ace40b492fe': { label: 'Gate.io', category: 'EXCHANGE', risk: 'LOW' },
  '0x1c4b70a3968436b9a0a9cf5205c787eb81bb558c': { label: 'Gate.io 2', category: 'EXCHANGE', risk: 'LOW' },
  '0xe93381fb4c4f14bda253907b18fad305d799241a': { label: 'Huobi', category: 'EXCHANGE', risk: 'LOW' },
  '0xfdb16996831753d5331ff813c29a93c76834a0ad': { label: 'Huobi 2', category: 'EXCHANGE', risk: 'LOW' },
  '0xeee28d484628d41a82d01e21d12e2e78d69920da': { label: 'Huobi 3', category: 'EXCHANGE', risk: 'LOW' },
  '0x5c985e89dde482efe97ea9f1950ad149eb73829b': { label: 'Huobi 4', category: 'EXCHANGE', risk: 'LOW' },
  '0xdc76cd25977e0a5ae17155770273ad58648900d3': { label: 'Huobi 5', category: 'EXCHANGE', risk: 'LOW' },
  '0xadb2b42f6bd96f5c65920b9ac88619dce4166f94': { label: 'Huobi 6', category: 'EXCHANGE', risk: 'LOW' },
  '0xa8660c8ffd6d578f657b72c0c811284aef0b75e9': { label: 'Huobi 7', category: 'EXCHANGE', risk: 'LOW' },
  '0x1062a747393198f70f71ec65a582423dba7e5ab3': { label: 'Huobi 8', category: 'EXCHANGE', risk: 'LOW' },
  '0x46340b20830761efd32832a74d7169b29feb9758': { label: 'Crypto.com 1', category: 'EXCHANGE', risk: 'LOW' },
  '0x7758e507850da48cd47df1fb5f875c23e3340c50': { label: 'Crypto.com 2', category: 'EXCHANGE', risk: 'LOW' },
  '0xcffad3200574698b78f32232aa9d63eabd290703': { label: 'Crypto.com', category: 'EXCHANGE', risk: 'LOW' },
  '0xae2d4617c862309a3d75a0ffb358c7a5009c673f': { label: 'Kraken 2', category: 'EXCHANGE', risk: 'LOW' },
  '0x267be1c1d684f78cb4f6a176c4911b741e4ffdc0': { label: 'Kraken 3', category: 'EXCHANGE', risk: 'LOW' },
  '0xfa52274dd61e1643d2205169732f29114bc240b3': { label: 'Kraken 4', category: 'EXCHANGE', risk: 'LOW' },
  '0xa83b11093c858c86321fbc4c20fe82cdbd58e09e': { label: 'Kraken 5', category: 'EXCHANGE', risk: 'LOW' },
  '0xae7ab96520de3a18e5e111b5eaab095312d7fe84': { label: 'Lido: stETH', category: 'DEFI', risk: 'LOW' },
  '0xfe89cc7abb2fbe2a35094e6cf77ad98b4a8e9d57': { label: 'MEXC', category: 'EXCHANGE', risk: 'LOW' },
  '0x75e89d5979e4f6fba9f97c104c2f0afb3f1dcb88': { label: 'MEXC 2', category: 'EXCHANGE', risk: 'LOW' },
  '0xc5451b523d5fffe1351337a221688a62ee5dfff3': { label: 'MEXC 3', category: 'EXCHANGE', risk: 'LOW' },
  '0x3c02290922a3618a4646e3bbca65853ea45fe7c6': { label: 'Bitget', category: 'EXCHANGE', risk: 'LOW' },
  '0x0639556f03714a74a5feeaf5736a4a64ff70d206': { label: 'Bitget 2', category: 'EXCHANGE', risk: 'LOW' },
  '0x5041ed759dd4afc3a72b8192c143f72f4724081a': { label: 'OKX', category: 'EXCHANGE', risk: 'LOW' },
  '0x236f9f97e0e62388479bf9e5ba4889e46b0273c3': { label: 'OKX 2', category: 'EXCHANGE', risk: 'LOW' },
  '0x461249076b88189f8ac9418de28b365859e46bfd': { label: 'OKX 3', category: 'EXCHANGE', risk: 'LOW' },
  '0x6cc5f688a315f3dc28a7781717a9a798a59fda7b': { label: 'OKX 4', category: 'EXCHANGE', risk: 'LOW' },

  // в•ђв•ђв•ђ BRIDGES в•ђв•ђв•ђ
  '0x3ee18b2214aff97000d974cf647e7c347e8fa585': { label: 'Wormhole Bridge', category: 'BRIDGE', risk: 'MEDIUM' },
  '0xa0c68c638235ee32657e8f720a23cec1bfc77c77': { label: 'Polygon (Matic) Bridge', category: 'BRIDGE', risk: 'LOW' },
  '0x40ec5b33f54e0e8a33a975908c5ba1c14e5bbbdf': { label: 'Polygon ERC20 Bridge', category: 'BRIDGE', risk: 'LOW' },
  '0x8eb8a3b98659cce290402893d0123abb75e3ab28': { label: 'Avalanche Bridge', category: 'BRIDGE', risk: 'LOW' },
  '0x3154cf16ccdb4c6d922629664174b904d80f2c35': { label: 'Base: L1 Bridge', category: 'BRIDGE', risk: 'LOW' },
  '0x49048044d57e1c92a77f79988d21fa8faf74e97e': { label: 'Base: Portal', category: 'BRIDGE', risk: 'LOW' },
  '0x8484ef722627bf18ca5ae6bcf031c23e6e922b30': { label: 'Arbitrum: Bridge', category: 'BRIDGE', risk: 'LOW' },
  '0xa3a7b6f88361f48403514059f1f16c8e78d60eec': { label: 'Arbitrum: L1 Gateway', category: 'BRIDGE', risk: 'LOW' },
  '0x99c9fc46f92e8a1c0dec1b1747d010903e884be1': { label: 'Optimism: Gateway', category: 'BRIDGE', risk: 'LOW' },
  '0xa77b93dbf2a7da3da3dba01fbc56025d3090fa18': { label: 'zkSync: L1 Bridge', category: 'BRIDGE', risk: 'LOW' },
  '0x32400084c286cf3e17e7b677ea9583e60a000324': { label: 'zkSync Era: Diamond Proxy', category: 'BRIDGE', risk: 'LOW' },
  '0xa67f5b5f1dcdbec902eaa6b2de7edc0b5c31fa2f': { label: 'Arbitrum Nitro', category: 'BRIDGE', risk: 'LOW' },

  // в•ђв•ђв•ђ DEX (low risk but good context) в•ђв•ђв•ђ
  '0x7a250d5630b4cf539739df2c5dacb4c659f2488d': { label: 'Uniswap V2: Router', category: 'DEX', risk: 'LOW' },
  '0xe592427a0aece92de3edee1f18e0157c05861564': { label: 'Uniswap V3: Router', category: 'DEX', risk: 'LOW' },
  '0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45': { label: 'Uniswap V3: Router 2', category: 'DEX', risk: 'LOW' },
  '0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad': { label: 'Uniswap Universal Router', category: 'DEX', risk: 'LOW' },
  '0x1111111254fb6c44bac0bed2854e76f90643097d': { label: '1inch V4 Router', category: 'DEX', risk: 'LOW' },
  '0x1111111254eeb25477b68fb85ed929f73a960582': { label: '1inch V5 Router', category: 'DEX', risk: 'LOW' },
  '0x881d40237659c251811cec9c364ef91dc08d300c': { label: 'Metamask: Swap Router', category: 'DEX', risk: 'LOW' },
  '0xdef1c0ded9bec7f1a1670819833240f027b25eff': { label: '0x Exchange', category: 'DEX', risk: 'LOW' },
  '0x66a9893cc07d91d95644aedd05d03f95e1dba8af': { label: 'Uniswap V4 Router', category: 'DEX', risk: 'LOW' },

  // в•ђв•ђв•ђ KNOWN EXPLOITERS / STOLEN FUNDS в•ђв•ђв•ђ
  '0x098b716b8aaf21512996dc57eb0615e2383e2f96': { label: 'Ronin Bridge Exploiter (Lazarus DPRK)', category: 'HACKER', risk: 'CRITICAL' },
  '0x0e6168c8e91e7b1f8e1e3b2d9e60d0b5c6a7c1f5': { label: 'Known Lazarus Address', category: 'HACKER', risk: 'CRITICAL' },
  '0x9fc3da866e7df3a1c57ade1a97c9f00a70f010c8': { label: 'Harmony Bridge Exploiter', category: 'HACKER', risk: 'CRITICAL' },
  '0x629e7da20197a5429d30da36e77d06cdf796b71a': { label: 'Multichain Bridge Exploiter', category: 'HACKER', risk: 'CRITICAL' },
  '0xeb31973e0febf3e3d7058234a5ebbae1ab4b8c23': { label: 'Euler Finance Exploiter', category: 'HACKER', risk: 'CRITICAL' },
  '0xb66cd966670d962c227b3eaba30a872dbfb995db': { label: 'Nomad Bridge Exploiter', category: 'HACKER', risk: 'CRITICAL' },

  // в•ђв•ђв•ђ BURN ADDRESSES в•ђв•ђв•ђ
  '0x0000000000000000000000000000000000000000': { label: 'Null Address (Burn)', category: 'BURN', risk: 'LOW' },
  '0x000000000000000000000000000000000000dead': { label: 'Dead Address (Burn)', category: 'BURN', risk: 'LOW' },
};

function checkAddressIntel(addr) {
  if (!addr) return null;
  const key = addr.toLowerCase();
  return ADDRESS_INTEL[key] || null;
}

// OFAC SDN list вЂ” Tornado Cash and known state-actor addresses
// Source: treasury.gov/resource-center/sanctions/SDN-List (digital asset section)
const OFAC_ADDRS = new Set([
  // Tornado Cash pools (sanctioned Aug 2022)
  '0x8589427373d6d84e98730d7795d8f6f8731fda16',
  '0x722122df12d4e14e13ac3b6895a86e84145b6967',
  '0xdd4c48c0b24039969fc16d1cdf626eab821d3384',
  '0xd90e2f925da726b50c4ed8d0fb90ad053324f31b',
  '0x47ce0c6ed5b0ce3d3a51fdb1c52dc66a7c3c2936',
  '0x910cbd523d972eb0a6f4cae4618ad62622b39dbf',
  '0xa160cdab225685da1d56aa342ad8841c3b53f291',
  '0xd4b88df4d29f5cedd6857912842cff3b20c8cfa3',
  '0x169ad27a470d064dede56a2d3ff727986b15d52b',
  '0x07687e702b410fa43f4cb4af7fa097918ffd2730',
  '0x23773e65ed146a459791799d01336db287f25334',
  '0x03893a7c7463ae47d46bc7f091665f1893656003',
  // Ronin Bridge / Lazarus (DPRK)
  '0x098b716b8aaf21512996dc57eb0615e2383e2f96',
  '0xa7e5d5a720f06526557c513402f2e6b5fa20b008',
  // Harmony Bridge
  '0x9fc3da866e7df3a1c57ade1a97c9f00a70f010c8',
  '0xd882cfc20f52f2599d84b8e8d58c7fb62cfe344b',
  '0x7f367cc41522ce07553e823bf3be79a889debe1b',
  '0xd691f27f38b395864ea86cfc7253969b409c362d',
  '0xaeaac358560e11f52454d997aaff2c5731b6f8a6',
  '0x1967d8af5bd86a497fb3dd7899a020e47560daaf',
]);

function isOfacSanctioned(addr) {
  return addr && OFAC_ADDRS.has(addr.toLowerCase());
}

// Known BTC mixer/scammer patterns
const BTC_INTEL = {
  'bc1qm34lsc65zpw79lxes69zkqmk6ee3ewf0j77s3h': { label: 'ChipMixer (sanctioned mixer)', category: 'MIXER', risk: 'CRITICAL' },
  // Add more as discovered
};
function checkBtcIntel(addr) { return addr ? BTC_INTEL[addr] || null : null; }

function safeBigInt(hex) { try { return hex ? BigInt(hex) : 0n; } catch { return 0n; } }

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// INPUT VALIDATION
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
const RE_IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)$/;
const RE_IPV6 = /^[0-9a-fA-F:]{2,45}$/;
const RE_BTC = /^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/;
const RE_EVM = /^0x[0-9a-fA-F]{40}$/;
const RE_TX_HASH = /^0x[0-9a-fA-F]{64}$/;
const RE_BTC_TX = /^[0-9a-fA-F]{64}$/;
const RE_DOMAIN = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
function isValidIP(s) { return RE_IPV4.test(s) || RE_IPV6.test(s); }
function isValidDomain(s) { return RE_DOMAIN.test(s) && s.length <= 253; }
function isValidEmail(s) { return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s) && s.length <= 254; }
function isValidUsername(s) { return /^[a-zA-Z0-9._-]{1,64}$/.test(s); }
function isValidBtc(s) { return RE_BTC.test(s); }
function isValidEvm(s) { return RE_EVM.test(s); }
function isValidTxHash(s) { return RE_TX_HASH.test(s); }
function isValidBtcTx(s) { return RE_BTC_TX.test(s); }

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// CACHING (in-memory) вЂ” reduces upstream load and improves response time
// On serverless this resets per cold start вЂ” fine, we just re-warm.
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
const cache = new Map(); // key -> { value, expires }
function cGet(k) { const e = cache.get(k); if (e && Date.now() < e.expires) return e.value; if (e) cache.delete(k); return null; }
function cSet(k, v, ttlMs) { cache.set(k, { value: v, expires: Date.now() + ttlMs }); if (cache.size > 2000) { const first = cache.keys().next().value; cache.delete(first); } return v; }

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 1. IP INVESTIGATE вЂ” geo + ports + reverse DNS + ASN
//    Queries: ip-api.com, Shodan InternetDB, Cloudflare DoH
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/ip/:ip', async (req, res) => {
  const ip = req.params.ip;
  if (!isValidIP(ip)) return res.status(400).json({ error: 'Invalid IP address format' });
  const cached = cGet('ip:' + ip);
  if (cached) return res.json(cached);
  const out = { ip, geo: null, ports: null, reverse_dns: null, threats: { proxy: false, hosting: false, mobile: false } };

  // All 3 in parallel
  const [geoR, shodanR, ptrR, dnsblR, abuseR, vtR] = await Promise.allSettled([
    // GEO: ip-api.com (HTTP!) в†’ freeipapi в†’ ipwho.is
    (async () => {
      try { const d = await jget('http://ip-api.com/json/' + ip + '?fields=66846719'); if (d.status === 'fail') throw new Error(d.message); return { country: d.country, code: d.countryCode, region: d.regionName, city: d.city, zip: d.zip, lat: d.lat, lon: d.lon, tz: d.timezone, isp: d.isp, org: d.org, as: d.as, as_name: d.asname, reverse: d.reverse, district: d.district, proxy: d.proxy, mobile: d.mobile, hosting: d.hosting, src: 'ip-api.com' }; }
      catch { try { const d = await jget('https://freeipapi.com/api/json/' + ip); return { country: d.countryName, code: d.countryCode, region: d.regionName, city: d.cityName, zip: d.zipCode, lat: d.latitude, lon: d.longitude, tz: d.timeZone, isp: null, org: null, as: null, as_name: null, reverse: null, district: null, proxy: d.isProxy, mobile: false, hosting: false, src: 'freeipapi.com' }; }
      catch { const d = await jget('https://ipwho.is/' + ip); if (!d.success) throw new Error(d.message); return { country: d.country, code: d.country_code, region: d.region, city: d.city, zip: d.postal, lat: d.latitude, lon: d.longitude, tz: d.timezone?.id, isp: d.connection?.isp, org: d.connection?.org, as: d.connection?.asn, as_name: null, reverse: null, district: null, proxy: false, mobile: false, hosting: false, src: 'ipwho.is' }; } }
    })(),
    // SHODAN InternetDB
    (async () => {
      const r = await sf('https://internetdb.shodan.io/' + ip); if (r.status === 404) return null;
      const d = await r.json();
      const svc = { 21:'FTP',22:'SSH',23:'Telnet',25:'SMTP',53:'DNS',80:'HTTP',110:'POP3',143:'IMAP',443:'HTTPS',445:'SMB',993:'IMAPS',1433:'MSSQL',3306:'MySQL',3389:'RDP',5432:'PostgreSQL',5900:'VNC',6379:'Redis',8080:'HTTP-Alt',8443:'HTTPS-Alt',9200:'Elasticsearch',27017:'MongoDB',11211:'Memcached',2049:'NFS',5985:'WinRM',6443:'K8s-API',9090:'Prometheus' };
      const danger = [21,22,23,445,3389,5900,6379,9200,27017,11211,2049,5985];
      return { ports: (d.ports||[]).map(p => ({ port: p, svc: svc[p]||'unknown', danger: danger.includes(p) })), hostnames: d.hostnames||[], vulns: (d.vulns||[]).map(v => ({ id: v, url: 'https://nvd.nist.gov/vuln/detail/' + v })), cpes: d.cpes||[], tags: d.tags||[] };
    })().catch(() => null),
    // REVERSE DNS via Cloudflare DoH
    (async () => {
      const octets = ip.split('.').reverse().join('.');
      const r = await sf('https://cloudflare-dns.com/dns-query?name=' + octets + '.in-addr.arpa&type=PTR', { headers: { 'Accept': 'application/dns-json' } });
      const d = await r.json();
      return (d.Answer||[]).map(a => a.data).filter(Boolean);
    })().catch(() => []),
    // DNSBL blacklist check вЂ” query 8 lists
    (async () => {
      const octets = ip.split('.').reverse().join('.');
      const lists = ['zen.spamhaus.org','bl.spamcop.net','b.barracudacentral.org','dnsbl.sorbs.net','spam.dnsbl.sorbs.net','all.s5h.net','dnsbl-1.uceprotect.net','psbl.surriel.com'];
      const checks = await Promise.allSettled(lists.map(async bl => {
        try {
          const r = await sf('https://cloudflare-dns.com/dns-query?name=' + octets + '.' + bl + '&type=A', { headers: { 'Accept': 'application/dns-json' } }, 5000);
          const d = await r.json();
          return { list: bl, listed: !!(d.Answer && d.Answer.length > 0) };
        } catch { return { list: bl, listed: false }; }
      }));
      return checks.map(r => r.status === 'fulfilled' ? r.value : { list: '?', listed: false });
    })().catch(() => []),
    // AbuseIPDB (optional key)
    (async () => {
      if (!KEYS.abuseipdb) return null;
      const r = await sf('https://api.abuseipdb.com/api/v2/check?ipAddress=' + ip + '&maxAgeInDays=90&verbose', { headers: { 'Key': KEYS.abuseipdb, 'Accept': 'application/json' } }, 8000);
      if (!r.ok) return null;
      const d = await r.json();
      const a = d.data;
      return { abuse_score: a.abuseConfidenceScore, total_reports: a.totalReports, last_reported: a.lastReportedAt, isp: a.isp, domain: a.domain, usage_type: a.usageType, is_tor: a.isTor, is_whitelisted: a.isWhitelisted, country: a.countryCode, reports: (a.reports || []).slice(0, 5).map(r => ({ date: r.reportedAt, categories: r.categories, comment: r.comment?.substring(0, 100) })) };
    })().catch(() => null),
    // VirusTotal IP (optional key)
    (async () => {
      if (!KEYS.virustotal) return null;
      const r = await sf('https://www.virustotal.com/api/v3/ip_addresses/' + ip, { headers: { 'x-apikey': KEYS.virustotal } }, 10000);
      if (!r.ok) return null;
      const d = await r.json();
      const a = d.data?.attributes;
      return { reputation: a?.reputation, malicious: a?.last_analysis_stats?.malicious || 0, suspicious: a?.last_analysis_stats?.suspicious || 0, harmless: a?.last_analysis_stats?.harmless || 0, undetected: a?.last_analysis_stats?.undetected || 0, as_owner: a?.as_owner, network: a?.network, country: a?.country };
    })().catch(() => null),
  ]);

  if (geoR.status === 'fulfilled' && geoR.value) {
    out.geo = geoR.value;
    out.threats = { proxy: !!geoR.value.proxy, hosting: !!geoR.value.hosting, mobile: !!geoR.value.mobile };
  }
  if (shodanR.status === 'fulfilled' && shodanR.value) out.ports = shodanR.value;
  if (ptrR.status === 'fulfilled') out.reverse_dns = ptrR.value;
  if (dnsblR.status === 'fulfilled') {
    const bl = dnsblR.value;
    out.blacklists = { checked: bl.length, listed: bl.filter(b => b.listed).length, results: bl };
  }
  if (abuseR.status === 'fulfilled' && abuseR.value) out.abuseipdb = abuseR.value;
  if (vtR.status === 'fulfilled' && vtR.value) out.virustotal = vtR.value;

  // Risk assessment
  const vulnCount = out.ports?.vulns?.length || 0;
  const dangerPorts = out.ports?.ports?.filter(p => p.danger).length || 0;
  out.risk = vulnCount > 5 ? 'CRITICAL' : vulnCount > 0 ? 'HIGH' : dangerPorts > 0 ? 'MEDIUM' : (out.abuseipdb?.abuse_score > 50 ? 'HIGH' : 'LOW');
  out.map = out.geo ? 'https://www.google.com/maps?q=' + out.geo.lat + ',' + out.geo.lon : null;

  cSet('ip:' + ip, out, 10 * 60 * 1000);
  res.json(out);
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 2. PHONE INVESTIGATE вЂ” parse + carrier + format + dorks
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/phone/:num', async (req, res) => {
  try {
    const num = req.params.num;
    if (!/^[+\d\s\-()]{5,20}$/.test(num)) return res.status(400).json({ error: 'Invalid phone format. Use international format: +14155552671' });
    const p = parsePhoneNumberFromString(num);
    if (!p) return res.json({ error: 'Cannot parse. Use international format: +14155552671' });
    const e164 = p.format('E.164');
    const nat = p.nationalNumber;
    const cc = p.countryCallingCode;
    const intl = p.formatInternational();
    const result = {
      valid: p.isValid(), possible: p.isPossible(), country: p.country, code: '+' + cc,
      type: p.getType() || 'UNKNOWN', national: nat, international: intl, e164, uri: p.getURI(),
      carrier: null,
      lookup_urls: {
        truecaller: 'https://www.truecaller.com/search/' + (p.country||'').toLowerCase() + '/' + nat,
        sync_me: 'https://sync.me/search/?number=' + encodeURIComponent(e164),
        whocalld: 'https://whocalld.com/+' + cc + nat,
        facebook: 'https://www.facebook.com/search/top/?q=' + encodeURIComponent(e164),
        telegram: 'https://t.me/+' + cc + nat,
        google: 'https://www.google.com/search?q=%22' + encodeURIComponent(e164) + '%22',
        google2: 'https://www.google.com/search?q=%22' + encodeURIComponent(intl) + '%22',
      },
      dorks: ['"' + e164 + '"', '"' + intl + '"', '"' + nat + '" site:facebook.com', '"' + nat + '" site:linkedin.com', 'intext:"' + nat + '" filetype:pdf'],
    };
    // ENHANCED: NumVerify carrier lookup (if key set)
    if (KEYS.numverify) {
      try {
        const r = await sf('http://apilayer.net/api/validate?access_key=' + KEYS.numverify + '&number=' + encodeURIComponent(e164), {}, 8000);
        if (r.ok) { const d = await r.json(); if (d.valid !== undefined) result.carrier = { name: d.carrier, type: d.line_type, location: d.location, country_name: d.country_name }; }
      } catch {}
    }
    res.json(result);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 3. EMAIL INVESTIGATE вЂ” Gravatar + reputation + infostealer
//    + MX check + disposable check + dorks
//    Queries: gravatar, emailrep.io, Hudson Rock, Cloudflare DoH
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
const DISPOSABLE_DOMAINS = new Set(['tempmail.com','guerrillamail.com','mailinator.com','10minutemail.com','throwaway.email','yopmail.com','trashmail.com','sharklasers.com','guerrillamailblock.com','grr.la','dispostable.com','maildrop.cc','temp-mail.org','fakeinbox.com','mailnesia.com','tmpmail.net','mohmal.com','emailondeck.com','33mail.com','getnada.com','burnermail.io','inboxbear.com','spamgourmet.com']);

app.get('/api/email/:email', async (req, res) => {
  const email = req.params.email.toLowerCase().trim();
  if (!isValidEmail(email)) return res.status(400).json({ error: 'Invalid email format' });
  const cached = cGet('email:' + email);
  if (cached) return res.json(cached);
  const [user, domain] = email.split('@');
  if (!user || !domain) return res.json({ error: 'Invalid email format' });
  const { createHash } = await import('crypto');
  const md5 = createHash('md5').update(email).digest('hex');

  const [gravR, repR, hudsonR, mxR] = await Promise.allSettled([
    // Gravatar profile
    (async () => { const r = await sf('https://gravatar.com/' + md5 + '.json', {}, 5000); if (!r.ok) return null; const d = await r.json(); return d.entry?.[0] || null; })(),
    // emailrep.io
    (async () => { const r = await sf('https://emailrep.io/' + encodeURIComponent(email), { headers: { 'User-Agent': 'TachiTrack' } }, 8000); if (!r.ok) return null; return r.json(); })(),
    // Hudson Rock infostealer
    (async () => { const r = await sf('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=' + encodeURIComponent(email), {}, 8000); if (!r.ok) return null; return r.json(); })(),
    // MX record check
    (async () => { const r = await sf('https://cloudflare-dns.com/dns-query?name=' + domain + '&type=MX', { headers: { 'Accept': 'application/dns-json' } }); const d = await r.json(); return (d.Answer || []).map(a => a.data); })(),
  ]);

  const grav = gravR.status === 'fulfilled' ? gravR.value : null;
  const rep = repR.status === 'fulfilled' ? repR.value : null;
  const hudson = hudsonR.status === 'fulfilled' ? hudsonR.value : null;
  const mx = mxR.status === 'fulfilled' ? mxR.value : [];

  // ENHANCED: HIBP breach names (if key set)
  let breaches = null;
  if (KEYS.hibp) {
    try {
      const r = await sf('https://haveibeenpwned.com/api/v3/breachedaccount/' + encodeURIComponent(email) + '?truncateResponse=false', { headers: { 'hibp-api-key': KEYS.hibp, 'User-Agent': 'TachiTrack' } }, 8000);
      if (r.ok) breaches = (await r.json()).map(b => ({ name: b.Name, domain: b.Domain, date: b.BreachDate, count: b.PwnCount, data_classes: b.DataClasses, is_verified: b.IsVerified, is_sensitive: b.IsSensitive }));
      else if (r.status === 404) breaches = [];
    } catch {}
  }

  // ENHANCED: Hunter.io email verification (if key set)
  let hunter = null;
  if (KEYS.hunter) {
    try {
      const r = await sf('https://api.hunter.io/v2/email-verifier?email=' + encodeURIComponent(email) + '&api_key=' + KEYS.hunter, {}, 8000);
      if (r.ok) { const d = await r.json(); hunter = { status: d.data?.status, score: d.data?.score, smtp_server: d.data?.smtp_server, smtp_check: d.data?.smtp_check, disposable: d.data?.disposable, webmail: d.data?.webmail, mx_records: d.data?.mx_records, sources: d.data?.sources }; }
    } catch {}
  }

  const result = {
    email, user, domain,
    mx_records: mx,
    has_mx: mx.length > 0,
    is_disposable: DISPOSABLE_DOMAINS.has(domain),
    gravatar: grav ? { name: grav.displayName, location: grav.currentLocation, about: grav.aboutMe, avatar: 'https://gravatar.com/avatar/' + md5 + '?s=200', urls: (grav.urls || []).map(u => ({ title: u.title, url: u.value })) } : null,
    reputation: rep ? { score: rep.reputation, suspicious: rep.suspicious, references: rep.references, blacklisted: rep.details?.blacklisted, malicious_activity: rep.details?.malicious_activity, credentials_leaked: rep.details?.credentials_leaked, data_breach: rep.details?.data_breach, spam: rep.details?.spam, profiles: rep.details?.profiles } : null,
    infostealer: hudson && hudson.stealers ? { compromised: hudson.stealers.length > 0, count: hudson.stealers.length, stealers: hudson.stealers.slice(0, 5).map(s => ({ computer_name: s.computer_name, os: s.operating_system, date: s.date_compromised, malware: s.malware_path })) } : null,
    breaches: breaches,
    hunter: hunter,
    lookup_urls: {
      haveibeenpwned: 'https://haveibeenpwned.com/account/' + encodeURIComponent(email),
      intelx: 'https://intelx.io/?s=' + encodeURIComponent(email),
      dehashed: 'https://dehashed.com/search?query=' + encodeURIComponent(email),
      leakpeek: 'https://leakpeek.com/search?query=' + encodeURIComponent(email),
      osint_industries: 'https://app.osint.industries/results?query=' + encodeURIComponent(email),
      google: 'https://www.google.com/search?q=%22' + encodeURIComponent(email) + '%22',
    },
    dorks: ['"' + email + '"', '"' + email + '" password OR leak', '"' + user + '" site:pastebin.com', '"' + email + '" filetype:pdf', '"' + email + '" site:linkedin.com'],
  };
  cSet('email:' + email, result, 10 * 60 * 1000);
  res.json(result);
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 4. USERNAME INVESTIGATE вЂ” Sherlock-style detection
//    Uses HEAD for sites with clean 404s, GET+regex for sites
//    that return 200 for missing users (Instagram, FB, TikTokвЂ¦)
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// Site detection methods:
//   m:'H' = HEAD, status 2xx = found (default)
//   m:'G' = GET, body does NOT match `nf` regex = found
//   m:'S' = HEAD, specific status codes (in `ok` array) = found
// Sites marked with body-regex detection are "confirmed" reliable.
// HEAD-only sites are "likely" вЂ” manual verification recommended.
const SITES = [
  // в”Ђв”Ђ Dev & Code (clean 404s, high trust) в”Ђв”Ђ
  { n:'GitHub', u:'https://github.com/{u}' },
  { n:'GitLab', u:'https://gitlab.com/{u}' },
  { n:'Bitbucket', u:'https://bitbucket.org/{u}/' },
  { n:'CodePen', u:'https://codepen.io/{u}' },
  { n:'Replit', u:'https://replit.com/@{u}' },
  { n:'NPM', u:'https://www.npmjs.com/~{u}' },
  { n:'PyPI', u:'https://pypi.org/user/{u}/' },
  { n:'RubyGems', u:'https://rubygems.org/profiles/{u}' },
  { n:'Crates.io', u:'https://crates.io/users/{u}' },
  { n:'Docker Hub', u:'https://hub.docker.com/u/{u}' },
  { n:'Codewars', u:'https://www.codewars.com/users/{u}' },
  { n:'HackerRank', u:'https://www.hackerrank.com/{u}' },
  { n:'LeetCode', u:'https://leetcode.com/{u}' },
  { n:'Kaggle', u:'https://www.kaggle.com/{u}' },
  { n:'DEV.to', u:'https://dev.to/{u}' },
  { n:'Hashnode', u:'https://hashnode.com/@{u}' },
  { n:'StackOverflow', u:'https://stackoverflow.com/users/{u}' },
  { n:'HackerNews', u:'https://news.ycombinator.com/user?id={u}', m:'G', nf:/No such user/i },
  { n:'Observable', u:'https://observablehq.com/@{u}' },
  { n:'Launchpad', u:'https://launchpad.net/~{u}' },
  { n:'HackerOne', u:'https://hackerone.com/{u}' },
  { n:'Bugcrowd', u:'https://bugcrowd.com/{u}' },
  { n:'TryHackMe', u:'https://tryhackme.com/p/{u}' },
  // в”Ђв”Ђ Social (body matching for reliability) в”Ђв”Ђ
  { n:'Reddit', u:'https://www.reddit.com/user/{u}/about.json', m:'G', nf:/"error":\s*404|"data":\s*null/i },
  { n:'Instagram', u:'https://www.instagram.com/{u}/', m:'G', nf:/Sorry, this page isn'?t available|page not found/i },
  { n:'TikTok', u:'https://www.tiktok.com/@{u}', m:'G', nf:/Couldn'?t find this account|user not found/i },
  { n:'Facebook', u:'https://www.facebook.com/{u}', m:'G', nf:/content isn'?t available|page isn'?t available|log in to continue/i },
  { n:'Pinterest', u:'https://www.pinterest.com/{u}/', m:'G', nf:/User not found|Sorry, we could not find/i },
  { n:'Threads', u:'https://www.threads.net/@{u}', m:'G', nf:/Sorry, this page|Page not found/i },
  { n:'X/Twitter', u:'https://x.com/{u}', m:'G', nf:/This account doesn'?t exist|page doesn'?t exist/i },
  { n:'YouTube', u:'https://www.youtube.com/@{u}', m:'G', nf:/This page isn'?t available|404 Not Found/i },
  { n:'Twitch', u:'https://www.twitch.tv/{u}' },
  { n:'LinkedIn', u:'https://www.linkedin.com/in/{u}' },
  { n:'Tumblr', u:'https://{u}.tumblr.com' },
  { n:'Medium', u:'https://medium.com/@{u}' },
  { n:'Substack', u:'https://{u}.substack.com' },
  { n:'WordPress', u:'https://{u}.wordpress.com' },
  { n:'Mastodon.social', u:'https://mastodon.social/@{u}' },
  { n:'Bluesky', u:'https://bsky.app/profile/{u}.bsky.social' },
  { n:'Telegram', u:'https://t.me/{u}', m:'G', nf:/If you have Telegram|tgme_page_title/i, found:/tgme_page_photo|tgme_page_extra/i },
  { n:'Gravatar', u:'https://gravatar.com/{u}' },
  { n:'About.me', u:'https://about.me/{u}' },
  { n:'Linktree', u:'https://linktr.ee/{u}' },
  { n:'Carrd', u:'https://{u}.carrd.co' },
  // в”Ђв”Ђ Creative & Media в”Ђв”Ђ
  { n:'SoundCloud', u:'https://soundcloud.com/{u}' },
  { n:'Bandcamp', u:'https://{u}.bandcamp.com' },
  { n:'Last.fm', u:'https://www.last.fm/user/{u}' },
  { n:'DeviantArt', u:'https://www.deviantart.com/{u}' },
  { n:'Dribbble', u:'https://dribbble.com/{u}' },
  { n:'Behance', u:'https://www.behance.net/{u}' },
  { n:'ArtStation', u:'https://www.artstation.com/{u}' },
  { n:'Flickr', u:'https://www.flickr.com/people/{u}' },
  { n:'500px', u:'https://500px.com/p/{u}' },
  { n:'Vimeo', u:'https://vimeo.com/{u}' },
  { n:'Unsplash', u:'https://unsplash.com/@{u}' },
  { n:'Pexels', u:'https://www.pexels.com/@{u}' },
  { n:'VSCO', u:'https://vsco.co/{u}' },
  { n:'Wattpad', u:'https://www.wattpad.com/user/{u}' },
  { n:'Goodreads', u:'https://www.goodreads.com/{u}' },
  { n:'Spotify', u:'https://open.spotify.com/user/{u}' },
  { n:'Mixcloud', u:'https://www.mixcloud.com/{u}/' },
  { n:'Archive.org', u:'https://archive.org/details/@{u}' },
  // в”Ђв”Ђ Gaming в”Ђв”Ђ
  { n:'Steam', u:'https://steamcommunity.com/id/{u}' },
  { n:'Chess.com', u:'https://www.chess.com/member/{u}' },
  { n:'Lichess', u:'https://lichess.org/@/{u}' },
  { n:'Roblox', u:'https://www.roblox.com/users/profile?username={u}' },
  { n:'Minecraft (NameMC)', u:'https://namemc.com/profile/{u}' },
  { n:'Speedrun.com', u:'https://www.speedrun.com/users/{u}' },
  { n:'Itch.io', u:'https://{u}.itch.io' },
  { n:'Newgrounds', u:'https://{u}.newgrounds.com' },
  { n:'MyAnimeList', u:'https://myanimelist.net/profile/{u}' },
  { n:'AniList', u:'https://anilist.co/user/{u}' },
  { n:'Trakt.tv', u:'https://trakt.tv/users/{u}' },
  { n:'Letterboxd', u:'https://letterboxd.com/{u}' },
  // в”Ђв”Ђ Crypto & Web3 (all high-signal for investigation) в”Ђв”Ђ
  { n:'Keybase', u:'https://keybase.io/{u}' },
  { n:'OpenSea', u:'https://opensea.io/{u}' },
  { n:'Rarible', u:'https://rarible.com/{u}' },
  { n:'Foundation', u:'https://foundation.app/@{u}' },
  { n:'Mirror.xyz', u:'https://mirror.xyz/{u}' },
  { n:'Farcaster', u:'https://warpcast.com/{u}' },
  { n:'Lens', u:'https://hey.xyz/u/{u}' },
  // в”Ђв”Ђ Business в”Ђв”Ђ
  { n:'ProductHunt', u:'https://www.producthunt.com/@{u}' },
  { n:'Patreon', u:'https://www.patreon.com/{u}' },
  { n:'BuyMeACoffee', u:'https://www.buymeacoffee.com/{u}' },
  { n:'Ko-fi', u:'https://ko-fi.com/{u}' },
  { n:'Fiverr', u:'https://www.fiverr.com/{u}' },
  { n:'Gumroad', u:'https://{u}.gumroad.com' },
  { n:'Crunchbase', u:'https://www.crunchbase.com/person/{u}' },
  // в”Ђв”Ђ Forums & Communities в”Ђв”Ђ
  { n:'Quora', u:'https://www.quora.com/profile/{u}' },
  { n:'Disqus', u:'https://disqus.com/by/{u}' },
  { n:'Lobsters', u:'https://lobste.rs/~{u}' },
  { n:'InfoSec', u:'https://infosec.exchange/@{u}' },
  // в”Ђв”Ђ Fitness/Activity в”Ђв”Ђ
  { n:'Strava', u:'https://www.strava.com/athletes/{u}' },
  { n:'Duolingo', u:'https://www.duolingo.com/profile/{u}' },
  // в”Ђв”Ђ Video в”Ђв”Ђ
  { n:'Rumble', u:'https://rumble.com/user/{u}' },
  { n:'BitChute', u:'https://www.bitchute.com/channel/{u}/' },
  { n:'DailyMotion', u:'https://www.dailymotion.com/{u}' },
  // в”Ђв”Ђ Photo/Design в”Ђв”Ђ
  { n:'Figma', u:'https://www.figma.com/@{u}' },
  // в”Ђв”Ђ Shopping в”Ђв”Ђ
  { n:'Etsy', u:'https://www.etsy.com/shop/{u}' },
  { n:'Poshmark', u:'https://poshmark.com/closet/{u}' },
  // в”Ђв”Ђ Misc в”Ђв”Ђ
  { n:'Imgur', u:'https://imgur.com/user/{u}' },
  { n:'Trello', u:'https://trello.com/{u}' },
  { n:'Flipboard', u:'https://flipboard.com/@{u}' },
  { n:'Slideshare', u:'https://www.slideshare.net/{u}' },
  { n:'Scribd', u:'https://www.scribd.com/{u}' },
  { n:'Giphy', u:'https://giphy.com/{u}' },
  // в”Ђв”Ђ Regional в”Ђв”Ђ
  { n:'VK', u:'https://vk.com/{u}' },
  { n:'Pixiv', u:'https://www.pixiv.net/users/{u}' },
  { n:'Zhihu', u:'https://www.zhihu.com/people/{u}' },
  { n:'Douban', u:'https://www.douban.com/people/{u}' },
  { n:'NicoVideo', u:'https://www.nicovideo.jp/user/{u}' },
];

app.get('/api/user/:u', async (req, res) => {
  const u = req.params.u;
  if (!isValidUsername(u)) return res.status(400).json({ error: 'Invalid username (alphanumeric, dot, dash, underscore, max 64 chars)' });
  const ue = encodeURIComponent(u);
  const cached = cGet('user:' + u.toLowerCase());
  if (cached) return res.json(cached);

  // Build full URL list
  const targets = SITES.map(s => ({ ...s, url: s.u.replace(/\{u\}/g, ue) }));

  // Process in parallel batches (25 at a time to keep memory reasonable)
  const BATCH = 25;
  const allResults = [];
  for (let i = 0; i < targets.length; i += BATCH) {
    const batch = targets.slice(i, i + BATCH);
    const results = await Promise.allSettled(batch.map(async s => {
      const method = s.m || 'H';
      const deadline = new AbortController();
      const to = setTimeout(() => deadline.abort(), 6000);
      try {
        if (method === 'G') {
          // Fetch a chunk of body and regex match
          const r = await fetch(s.url, { method: 'GET', redirect: 'follow', signal: deadline.signal, headers: { 'User-Agent': UA, 'Accept': 'text/html,application/json;q=0.9,*/*;q=0.8' } });
          clearTimeout(to);
          if (r.status >= 500) return { name: s.n, url: s.url, found: false, confidence: 'error' };
          if (r.status === 404) return { name: s.n, url: s.url, found: false, confidence: 'confirmed' };
          // Read up to 48KB of body вЂ” enough for "not found" match without big downloads
          const reader = r.body?.getReader();
          let text = ''; let total = 0;
          if (reader) {
            while (total < 49152) {
              const { done, value } = await reader.read();
              if (done) break;
              text += Buffer.from(value).toString('utf8');
              total += value.length;
            }
            try { reader.cancel(); } catch {}
          }
          const notFound = s.nf && s.nf.test(text);
          const foundHint = s.found ? s.found.test(text) : true;
          const found = !notFound && foundHint && r.status < 400;
          return { name: s.n, url: s.url, found, confidence: 'confirmed' };
        } else {
          const r = await fetch(s.url, { method: 'HEAD', redirect: 'manual', signal: deadline.signal, headers: { 'User-Agent': UA } });
          clearTimeout(to);
          // Manual redirect: 3xx to same-host profile page usually = found (canonical), but 3xx to /login or /home often = not found
          if (r.status === 404 || r.status === 410) return { name: s.n, url: s.url, found: false, confidence: 'confirmed' };
          if (r.status >= 300 && r.status < 400) {
            const loc = r.headers.get('location') || '';
            if (/\/(login|signin|signup|404|not_?found|error|home|search)/i.test(loc)) return { name: s.n, url: s.url, found: false, confidence: 'confirmed' };
            return { name: s.n, url: s.url, found: true, confidence: 'likely' };
          }
          return { name: s.n, url: s.url, found: r.status >= 200 && r.status < 300, confidence: 'likely' };
        }
      } catch {
        clearTimeout(to);
        return { name: s.n, url: s.url, found: false, confidence: 'error' };
      }
    }));
    results.forEach(r => allResults.push(r.status === 'fulfilled' ? r.value : { name: '?', url: '', found: false, confidence: 'error' }));
  }

  allResults.sort((a, b) => (b.found - a.found) || a.name.localeCompare(b.name));
  const out = {
    username: u,
    total: SITES.length,
    found: allResults.filter(x => x.found).length,
    confirmed: allResults.filter(x => x.found && x.confidence === 'confirmed').length,
    results: allResults,
    lookup_urls: {
      whatsmyname: 'https://whatsmyname.app/?q=' + ue,
      osint_industries: 'https://app.osint.industries/results?query=' + ue,
      sherlock_github: 'https://github.com/sherlock-project/sherlock',
      google: 'https://www.google.com/search?q=%22' + ue + '%22',
      google_site_twitter: 'https://www.google.com/search?q=%22' + ue + '%22+site%3Atwitter.com+OR+site%3Ax.com',
    },
    note: 'Results marked "confirmed" used body-content matching. "Likely" used HTTP status only and may have false positives on some platforms.',
  };
  cSet('user:' + u.toLowerCase(), out, 5 * 60 * 1000);
  res.json(out);
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 5. DOMAIN INVESTIGATE вЂ” DNS + subs + WHOIS + SSL + headers
//    + Wayback + URLhaus + security scoring вЂ” ALL IN ONE
//    Queries: Cloudflare DoH, crt.sh, RDAP, who-dat, archive.org,
//             urlhaus-api.abuse.ch, target URL headers
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/domain/:input', async (req, res) => {
  const domain = cleanDomain(req.params.input);
  if (!isValidDomain(domain)) return res.status(400).json({ error: 'Invalid domain format' });
  const cached = cGet('domain:' + domain);
  if (cached) return res.json(cached);
  const root = rootDomain(req.params.input);

  const [dnsR, subsR, whoisR, whoisR2, waybackR, urlhausR, headersR, sslR] = await Promise.allSettled([
    // DNS all types
    (async () => {
      const types = ['A','AAAA','MX','NS','TXT','CNAME','SOA','CAA'];
      const all = await Promise.allSettled(types.map(async t => {
        const r = await sf('https://cloudflare-dns.com/dns-query?name=' + domain + '&type=' + t, { headers: { 'Accept': 'application/dns-json' } });
        const d = await r.json(); return { type: t, records: (d.Answer || []).map(a => ({ val: a.data, ttl: a.TTL })) };
      }));
      const records = {}; const sec = { spf: false, dmarc: false, dkim: false, caa: false };
      all.forEach(r => { if (r.status === 'fulfilled' && r.value.records.length) { records[r.value.type] = r.value.records; if (r.value.type === 'TXT') r.value.records.forEach(rec => { const v = rec.val.replace(/"/g, ''); if (v.includes('v=spf1')) sec.spf = true; if (v.includes('v=DMARC1')) sec.dmarc = true; if (v.includes('v=DKIM1')) sec.dkim = true; }); if (r.value.type === 'CAA') sec.caa = true; } });
      return { records, security: sec };
    })(),
    // Subdomains via crt.sh
    (async () => {
      const r = await sf('https://crt.sh/?q=%25.' + domain + '&output=json', {}, 20000); if (!r.ok) return [];
      const data = await r.json(); const subs = {};
      data.forEach(e => { (e.name_value || '').split('\n').forEach(raw => { const n = raw.replace(/^\*\./, '').toLowerCase().trim(); if (n && n.endsWith(domain) && n !== domain) subs[n] = { sub: n, date: e.not_before }; }); });
      return Object.values(subs).sort((a, b) => a.sub < b.sub ? -1 : 1);
    })().catch(() => []),
    // WHOIS via RDAP
    (async () => {
      const r = await sf('https://rdap.org/domain/' + root, { headers: { 'Accept': 'application/rdap+json' } }, 10000);
      if (!r.ok) return null; const rd = await r.json(); const lines = [];
      if (rd.ldhName) lines.push('Domain: ' + rd.ldhName);
      if (rd.status) lines.push('Status: ' + rd.status.join(', '));
      if (rd.events) rd.events.forEach(e => lines.push(e.eventAction + ': ' + e.eventDate));
      if (rd.nameservers) lines.push('NS: ' + rd.nameservers.map(n => n.ldhName).join(', '));
      if (rd.entities) rd.entities.forEach(ent => { if (ent.roles) lines.push('\n[' + ent.roles.join(', ').toUpperCase() + ']'); if (ent.vcardArray?.[1]) ent.vcardArray[1].forEach(v => { if (v[0] === 'fn') lines.push('Name: ' + v[3]); if (v[0] === 'org') lines.push('Org: ' + (Array.isArray(v[3]) ? v[3][0] : v[3])); if (v[0] === 'email') lines.push('Email: ' + v[3]); }); });
      return lines.join('\n');
    })().catch(() => null),
    // WHOIS fallback via who-dat
    (async () => {
      const r = await sf('https://who-dat.as93.net/' + root, {}, 10000); if (!r.ok) return null;
      const d = await r.json(); const lines = [];
      if (d.domain_name) lines.push('Domain: ' + (Array.isArray(d.domain_name) ? d.domain_name[0] : d.domain_name));
      if (d.registrar) lines.push('Registrar: ' + d.registrar);
      if (d.creation_date) lines.push('Created: ' + d.creation_date);
      if (d.updated_date) lines.push('Updated: ' + d.updated_date);
      if (d.expiration_date) lines.push('Expires: ' + d.expiration_date);
      if (d.name_servers) lines.push('NS: ' + (Array.isArray(d.name_servers) ? d.name_servers.join(', ') : d.name_servers));
      return lines.join('\n');
    })().catch(() => null),
    // Wayback Machine
    tryJ('https://archive.org/wayback/available?url=' + encodeURIComponent(domain), 8000),
    // URLhaus malware check
    (async () => {
      const r = await sf('https://urlhaus-api.abuse.ch/v1/host/', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'host=' + domain }, 8000);
      if (!r.ok) return null; return r.json();
    })().catch(() => null),
    // HTTP headers + tech detection
    (async () => {
      if (!(await canFetchPublicHost(domain))) return { skipped: true, reason: 'Domain does not resolve to a public IP' };
      const r = await sf('https://' + domain, { method: 'HEAD', headers: { 'User-Agent': UA }, redirect: 'follow' }, 8000);
      const h = {}; r.headers.forEach((v, k) => { h[k] = v; });
      const tech = [];
      if (h['server']) tech.push(h['server']);
      if (h['x-powered-by']) tech.push(h['x-powered-by']);
      if (h['x-vercel-id']) tech.push('Vercel');
      if (h['x-netlify-id'] || h['x-nf-request-id']) tech.push('Netlify');
      if (h['cf-ray']) tech.push('Cloudflare');
      if (h['x-amz-cf-id']) tech.push('AWS CloudFront');
      if (h['x-github-request-id']) tech.push('GitHub Pages');
      if (h['fly-request-id']) tech.push('Fly.io');
      const missing = [];
      if (!h['strict-transport-security']) missing.push('HSTS');
      if (!h['x-frame-options']) missing.push('X-Frame-Options');
      if (!h['content-security-policy']) missing.push('CSP');
      if (!h['x-content-type-options']) missing.push('X-Content-Type-Options');
      return { status: r.status, tech, missing_security: missing, headers: h };
    })().catch(() => null),
    // SSL certificate analysis via crt.sh
    (async () => {
      const r = await sf('https://crt.sh/?q=' + domain + '&output=json&limit=5', {}, 10000);
      if (!r.ok) return null;
      const certs = await r.json();
      return certs.slice(0, 5).map(c => ({
        issuer: c.issuer_name, common_name: c.common_name,
        not_before: c.not_before, not_after: c.not_after,
        serial: c.serial_number,
        san: c.name_value ? c.name_value.split('\n').slice(0, 10) : [],
      }));
    })().catch(() => null),
  ]);

  const dns = dnsR.status === 'fulfilled' ? dnsR.value : null;
  const subs = subsR.status === 'fulfilled' ? subsR.value : [];
  const whois = whoisR.status === 'fulfilled' && whoisR.value ? whoisR.value : (whoisR2.status === 'fulfilled' ? whoisR2.value : null);
  const wb = waybackR.status === 'fulfilled' ? waybackR.value : null;
  const uh = urlhausR.status === 'fulfilled' ? urlhausR.value : null;
  const hdrs = headersR.status === 'fulfilled' ? headersR.value : null;
  const ssl = sslR.status === 'fulfilled' ? sslR.value : null;

  // ENHANCED: VirusTotal domain scan (if key set)
  let vt = null;
  if (KEYS.virustotal) {
    try {
      const r = await sf('https://www.virustotal.com/api/v3/domains/' + domain, { headers: { 'x-apikey': KEYS.virustotal } }, 10000);
      if (r.ok) { const d = await r.json(); const a = d.data?.attributes; vt = { reputation: a?.reputation, malicious: a?.last_analysis_stats?.malicious || 0, suspicious: a?.last_analysis_stats?.suspicious || 0, harmless: a?.last_analysis_stats?.harmless || 0, undetected: a?.last_analysis_stats?.undetected || 0, categories: a?.categories, creation_date: a?.creation_date ? new Date(a.creation_date * 1000).toISOString() : null, last_analysis: a?.last_analysis_date ? new Date(a.last_analysis_date * 1000).toISOString() : null, registrar: a?.registrar, tags: a?.tags }; }
    } catch {}
  }

  const hot = /admin|staging|dev|test|vpn|jenkins|gitlab|kibana|grafana|jira|api|internal|debug|portal|login|auth|mail|ftp|ssh|db|backup|old|legacy|beta|sandbox|secret|private|panel|console|ci|deploy|k8s|redis|elastic|mongo|mysql|phpmyadmin|sso|vault/i;

  const domainResult = {
    domain, root_domain: root, is_subdomain: domain !== root,
    dns: dns?.records || {},
    email_security: dns?.security || {},
    subdomains: { total: subs.length, interesting: subs.filter(s => hot.test(s.sub)), list: subs.slice(0, 100) },
    whois,
    tech: hdrs?.tech || [],
    http: hdrs ? { status: hdrs.status, skipped: !!hdrs.skipped, reason: hdrs.reason, missing_security: hdrs.missing_security || [], server: hdrs.headers?.['server'], powered_by: hdrs.headers?.['x-powered-by'] } : null,
    wayback: wb?.archived_snapshots?.closest ? { available: true, url: wb.archived_snapshots.closest.url, timestamp: wb.archived_snapshots.closest.timestamp } : { available: false },
    malware: uh ? { url_count: uh.urls_online || 0, threat: uh.query_status === 'no_results' ? 'CLEAN' : 'FLAGGED', urls: (uh.urls || []).slice(0, 5).map(u => ({ url: u.url, status: u.url_status, threat: u.threat, date: u.date_added })) } : null,
    ssl: ssl,
    virustotal: vt,
    lookup_urls: {
      wayback_all: 'https://web.archive.org/web/*/' + domain,
      archive_today: 'https://archive.ph/newest/' + domain,
      virustotal: 'https://www.virustotal.com/gui/domain/' + domain,
      urlscan: 'https://urlscan.io/search/#domain:' + domain,
      securitytrails: 'https://securitytrails.com/domain/' + domain,
      shodan: 'https://www.shodan.io/search?query=hostname:' + domain,
      google_cache: 'https://webcache.googleusercontent.com/search?q=cache:' + domain,
    }
  };
  cSet('domain:' + domain, domainResult, 10 * 60 * 1000);
  res.json(domainResult);
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 6. BTC INVESTIGATE вЂ” mempool.space full data
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/btc/:addr', async (req, res) => {
  const addr = req.params.addr;
  if (!isValidBtc(addr)) return res.status(400).json({ error: 'Invalid BTC address format' });
  const cached = cGet('btc:' + addr);
  if (cached) return res.json(cached);
  const intel = checkBtcIntel(addr);
  try {
    const [addrR, txsR] = await Promise.allSettled([
      jget('https://mempool.space/api/address/' + addr),
      jget('https://mempool.space/api/address/' + addr + '/txs').catch(() => []),
    ]);
    if (addrR.status !== 'fulfilled') throw new Error('mempool.space failed');
    const d = addrR.value; const cs = d.chain_stats || {}; const ms = d.mempool_stats || {};
    const recv = cs.funded_txo_sum || 0, spent = cs.spent_txo_sum || 0, bal = recv - spent;
    const sat = v => (v / 1e8).toFixed(8);

    const flags = [];
    if (bal === 0 && recv > 0) flags.push('FULLY_DRAINED');
    if (cs.tx_count > 10000) flags.push('EXTREME_VOLUME');
    else if (cs.tx_count > 1000) flags.push('HIGH_VOLUME');
    if (ms.tx_count > 0) flags.push('PENDING_TXS');
    const utxoCount = (cs.funded_txo_count || 0) - (cs.spent_txo_count || 0);
    if (utxoCount > 100) flags.push('MANY_UTXOS');
    if (intel) flags.push(intel.category);

    const txData = txsR.status === 'fulfilled' ? txsR.value : [];

    // First seen + age вЂ” ONLY reliable when we have all txs (mempool returns up to 50)
    // If total tx_count > returned count, we don't have the oldest tx в†’ don't show age
    let walletAgeDays = null, firstSeen = null, walletAgeKnown = false;
    if (Array.isArray(txData) && txData.length > 0) {
      const totalTxs = cs.tx_count || 0;
      const returnedTxs = txData.length;
      const haveOldest = returnedTxs >= totalTxs; // true only if we fetched all
      if (haveOldest) {
        const oldest = txData[txData.length - 1];
        if (oldest?.status?.block_time) {
          firstSeen = new Date(oldest.status.block_time * 1000).toISOString();
          walletAgeDays = Math.floor((Date.now() - oldest.status.block_time * 1000) / 86400000);
          walletAgeKnown = true;
          if (walletAgeDays < 7) flags.push('NEW_WALLET');
          else if (walletAgeDays < 30) flags.push('YOUNG_WALLET');
        }
      }
    }

    // Risk score
    let risk = 0;
    if (intel?.risk === 'CRITICAL') risk += 50;
    if (flags.includes('FULLY_DRAINED')) risk += 20;
    if (flags.includes('EXTREME_VOLUME')) risk += 25;
    if (flags.includes('MANY_UTXOS')) risk += 10;
    if (flags.includes('NEW_WALLET')) risk += 10;
    risk = Math.min(risk, 100);

    const btcResult = {
      addr: d.address, chain: 'BTC',
      intel,
      bal: sat(bal), recv: sat(recv), spent: sat(spent),
      tx_count: cs.tx_count, utxos: utxoCount, mempool_txs: ms.tx_count,
      wallet_age_days: walletAgeDays, first_seen: firstSeen, wallet_age_known: walletAgeKnown,
      risk_score: risk, risk_level: risk >= 60 ? 'HIGH_RISK' : risk >= 30 ? 'MEDIUM_RISK' : 'LOW_RISK',
      flags,
      txs: (Array.isArray(txData) ? txData : []).slice(0, 10).map(tx => ({ hash: tx.txid, confirmed: !!tx.status?.confirmed, block: tx.status?.block_height, time: tx.status?.block_time ? new Date(tx.status.block_time * 1000).toISOString() : null, fee: tx.fee, size: tx.size, inputs: (tx.vin || []).length, outputs: (tx.vout || []).length })),
      lookup_urls: { mempool: 'https://mempool.space/address/' + addr, blockchair: 'https://blockchair.com/bitcoin/address/' + addr, cielo: 'https://app.cielo.finance/profile/' + addr, oxt: 'https://oxt.me/address/' + addr, arkham: 'https://platform.arkhamintelligence.com/explorer/address/' + addr, chainabuse: 'https://www.chainabuse.com/address/' + addr, walletexplorer: 'https://www.walletexplorer.com/address/' + addr, bitinfocharts: 'https://bitinfocharts.com/bitcoin/address/' + addr, blockpath: 'https://blockpath.com/search/addr?q=' + addr },
    };
    cSet('btc:' + addr, btcResult, 2 * 60 * 1000);
    res.json(btcResult);
  } catch (e) {
    try { const d = await jget('https://blockchain.info/rawaddr/' + addr + '?limit=5'); const sat = v => (v / 1e8).toFixed(8); res.json({ addr: d.address, chain: 'BTC', intel, bal: sat(d.final_balance), recv: sat(d.total_received), spent: sat(d.total_sent), tx_count: d.n_tx, utxos: null, mempool_txs: null, flags: d.final_balance === 0 && d.total_received > 0 ? ['FULLY_DRAINED'] : [], txs: (d.txs || []).slice(0, 5).map(t => ({ hash: t.hash, confirmed: !!t.block_height, block: t.block_height, time: t.time ? new Date(t.time * 1000).toISOString() : null, fee: t.fee, size: t.size, inputs: (t.inputs || []).length, outputs: (t.out || []).length })), lookup_urls: { blockchain: 'https://www.blockchain.com/btc/address/' + addr, chainabuse: 'https://www.chainabuse.com/address/' + addr, cielo: 'https://app.cielo.finance/profile/' + addr }, src: 'blockchain.info' }); }
    catch (e2) { res.status(500).json({ error: e.message + ' / ' + e2.message }); }
  }
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 7. EVM INVESTIGATE вЂ” Blockscout v2 + RPC fallback
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/evm/:chain/:addr', async (req, res) => {
  const cid = req.params.chain.toLowerCase(), addr = req.params.addr, ch = CHAINS[cid];
  if (!ch) return res.status(400).json({ error: 'Unknown chain. Supported: ' + Object.keys(CHAINS).join(', ') });
  if (!isValidEvm(addr)) return res.status(400).json({ error: 'Invalid EVM address format' });
  const cacheKey = 'evm:' + cid + ':' + addr.toLowerCase();
  const cached = cGet(cacheKey);
  if (cached) return res.json(cached);

  const out = { addr, chain: ch.name, chainId: cid, symbol: ch.sym, lookup_urls: { explorer: ch.explorer + '/address/' + addr, cielo: 'https://app.cielo.finance/profile/' + addr, arkham: 'https://platform.arkhamintelligence.com/explorer/address/' + addr, metasleuth: 'https://metasleuth.io/result/' + cid + '/' + addr, debank: 'https://debank.com/profile/' + addr, chainabuse: 'https://www.chainabuse.com/address/' + addr, dune: 'https://dune.com/labels/' + addr, socketscan: 'https://socketscan.io/address/' + addr } };

  // Address intelligence check (known mixer/exchange/hacker)
  const intel = checkAddressIntel(addr);
  if (intel) { out.intel = intel; out.intel.sanctioned_ofac = isOfacSanctioned(addr); }

  // ENS reverse resolution (ETH only)
  if (cid === 'eth') {
    try {
      const r = await sf('https://api.ensideas.com/ens/resolve/' + addr, {}, 5000);
      if (r.ok) { const d = await r.json(); if (d.name) out.ens = d.name; if (d.avatar) out.ens_avatar = d.avatar; }
    } catch {}
  }

  // Try Blockscout first
  let blockscoutUsable = false;
  if (ch.bs) {
    try {
      const base = ch.bs + '/api/v2/addresses/' + addr;
      const [infoR, tokR, txR, cntR, ttrR] = await Promise.allSettled([sf(base,{},10000).then(r=>r.ok?r.json():null), sf(base+'/token-balances',{},10000).then(r=>r.ok?r.json():null), sf(base+'/transactions?limit=20',{},10000).then(r=>r.ok?r.json():null), sf(base+'/counters',{},10000).then(r=>r.ok?r.json():null), sf(base+'/token-transfers?limit=20',{},10000).then(r=>r.ok?r.json():null)]);
      const info=infoR.status==='fulfilled'?infoR.value:null, tok=tokR.status==='fulfilled'?tokR.value:null, tx=txR.status==='fulfilled'?txR.value:null, cnt=cntR.status==='fulfilled'?cntR.value:null, ttr=ttrR.status==='fulfilled'?ttrR.value:null;
      // CRITICAL FIX: only consider Blockscout usable if at least one endpoint returned data.
      // Previous code fell through to res.json(out) with all-null even on 4xx/5xx responses.
      blockscoutUsable = !!(info || tok || tx || cnt || ttr);
      if (!blockscoutUsable) throw new Error('Blockscout returned no data');
      if(info){out.type=info.is_contract?'CONTRACT':'EOA';out.bal=info.coin_balance?(parseInt(info.coin_balance)/1e18).toFixed(6):'0';out.name=info.name||info.ens_domain_name||null;out.is_verified=info.is_verified||false;out.creator=info.creator_address_hash||null;out.creation_tx=info.creation_tx_hash||null;}
      if(cnt){out.tx_count=parseInt(cnt.transactions_count)||0;out.token_transfers=parseInt(cnt.token_transfers_count)||0;out.gas_used=cnt.gas_usage_count||null;}
      if(tok&&Array.isArray(tok)){out.tokens=tok.filter(t=>t.token?.type==='ERC-20').slice(0,25).map(t=>({symbol:t.token?.symbol,name:t.token?.name,balance:t.value&&t.token?.decimals?(parseInt(t.value)/Math.pow(10,parseInt(t.token.decimals))).toFixed(4):t.value,contract:t.token?.address}));out.nft_count=tok.filter(t=>t.token?.type==='ERC-721'||t.token?.type==='ERC-1155').length;}
      if(tx&&tx.items){
        out.txs=tx.items.slice(0,10).map(t=>{
          const fromIntel=checkAddressIntel(t.from?.hash);
          const toIntel=checkAddressIntel(t.to?.hash);
          return {hash:t.hash,method:t.method||t.type,from:t.from?.hash,from_label:fromIntel?.label,to:t.to?.hash,to_label:toIntel?.label,value:t.value?(parseInt(t.value)/1e18).toFixed(6):'0',time:t.timestamp,status:t.status,fee:t.fee?.value?(parseInt(t.fee.value)/1e18).toFixed(8):null};
        });
        // Wallet age вЂ” only trustworthy if we have ALL transactions
        // (tx.items is limited to 20; if total count > 20 we don't know the real first tx)
        const totalTxs = parseInt(cnt?.transactions_count || '0') || 0;
        if (tx.items.length >= totalTxs && tx.items.length > 0) {
          const oldest = tx.items[tx.items.length - 1];
          if (oldest.timestamp) {
            out.wallet_age_days = Math.floor((Date.now() - new Date(oldest.timestamp).getTime()) / 86400000);
            out.wallet_age_known = true;
          }
        } else {
          out.wallet_age_known = false;
        }
      }
      if(ttr&&ttr.items){out.token_txs=ttr.items.slice(0,10).map(t=>{
        const fromIntel=checkAddressIntel(t.from?.hash);
        const toIntel=checkAddressIntel(t.to?.hash);
        return {hash:t.tx_hash,token:t.token?.symbol||'?',token_name:t.token?.name,from:t.from?.hash,from_label:fromIntel?.label,to:t.to?.hash,to_label:toIntel?.label,amount:t.total?.value&&t.total?.decimals?(parseInt(t.total.value)/Math.pow(10,parseInt(t.total.decimals))).toFixed(4):t.total?.value,type:t.token?.type,time:t.timestamp};
      });}

      // Counterparty analysis вЂ” track top interactions
      const counterparties = {};
      [...(out.txs||[]),...(out.token_txs||[])].forEach(t=>{
        [t.from,t.to].forEach(a=>{
          if(!a||a.toLowerCase()===addr.toLowerCase())return;
          const k=a.toLowerCase();
          if(!counterparties[k]){const intel=checkAddressIntel(k);counterparties[k]={address:k,count:0,label:intel?.label||null,category:intel?.category||null,risk:intel?.risk||null}}
          counterparties[k].count++;
        });
      });
      out.top_counterparties=Object.values(counterparties).sort((a,b)=>b.count-a.count).slice(0,8);

      // Detect mixer/exchange interactions
      const mixerHits=out.top_counterparties.filter(c=>c.category==='MIXER');
      const exchangeHits=out.top_counterparties.filter(c=>c.category==='EXCHANGE');
      const hackerHits=out.top_counterparties.filter(c=>c.category==='HACKER');

      // Build comprehensive flags
      const flags=[];
      if(out.type==='CONTRACT')flags.push('CONTRACT');
      if(out.bal==='0.000000'&&(out.tx_count||0)>0)flags.push('ZERO_BALANCE');
      if((out.tx_count||0)>10000)flags.push('EXTREME_ACTIVITY');
      else if((out.tx_count||0)>1000)flags.push('HIGH_ACTIVITY');
      if(out.nft_count>50)flags.push('NFT_HEAVY');
      if(out.wallet_age_known && out.wallet_age_days!==undefined && out.wallet_age_days<7)flags.push('NEW_WALLET');
      else if(out.wallet_age_known && out.wallet_age_days!==undefined && out.wallet_age_days<30)flags.push('YOUNG_WALLET');
      if(mixerHits.length>0)flags.push('MIXER_INTERACTION');
      if(exchangeHits.length>0)flags.push('CEX_OFFRAMP');
      if(hackerHits.length>0)flags.push('HACKER_CONNECTED');
      if(intel)flags.push(intel.category);
      if(isOfacSanctioned(addr))flags.push('OFAC_SANCTIONED');
      out.flags=flags;

      // Risk score
      let risk=0;
      if(intel?.risk==='CRITICAL')risk+=50;else if(intel?.risk==='HIGH')risk+=30;else if(intel?.risk==='MEDIUM')risk+=15;
      if(isOfacSanctioned(addr))risk+=50;
      if(mixerHits.length>0)risk+=25;
      if(hackerHits.length>0)risk+=35;
      if(out.wallet_age_known && out.wallet_age_days!==undefined && out.wallet_age_days<7)risk+=10;
      if((out.tx_count||0)>10000)risk+=5;
      out.risk_score=Math.min(risk,100);
      out.risk_level=risk>=60?'HIGH_RISK':risk>=30?'MEDIUM_RISK':'LOW_RISK';

      out.src='blockscout';
      cSet(cacheKey, out, 2 * 60 * 1000);
      return res.json(out);
    } catch {}
  }
  // RPC fallback
  try {
    const [bH,nH,code]=await Promise.all([evmRpc(cid,'eth_getBalance',[addr,'latest']),evmRpc(cid,'eth_getTransactionCount',[addr,'latest']),evmRpc(cid,'eth_getCode',[addr,'latest'])]);
    const bw=safeBigInt(bH);let n=0;try{if(nH)n=parseInt(nH,16);}catch{}if(isNaN(n))n=0;const isC=code&&code!=='0x'&&code.length>4;
    out.type=isC?'CONTRACT':'EOA';out.bal=(Number(bw)/1e18).toFixed(6);out.tx_count=n;out.flags=[];if(isC)out.flags.push('CONTRACT');if(bw===0n&&n>0)out.flags.push('ZERO_BALANCE');if(n>1000)out.flags.push('HIGH_ACTIVITY');if(intel)out.flags.push(intel.category);if(isOfacSanctioned(addr))out.flags.push('OFAC_SANCTIONED');out.src='rpc';
    let risk=0;if(intel?.risk==='CRITICAL')risk+=50;else if(intel?.risk==='HIGH')risk+=30;if(isOfacSanctioned(addr))risk+=50;out.risk_score=Math.min(risk,100);out.risk_level=risk>=60?'HIGH_RISK':risk>=30?'MEDIUM_RISK':'LOW_RISK';
    // ENHANCED: Etherscan token txs + normal txs (if key set)
    const scanAPIs = { eth:'https://api.etherscan.io',base:'https://api.basescan.org',arb:'https://api.arbiscan.io',op:'https://api-optimistic.etherscan.io',polygon:'https://api.polygonscan.com',bsc:'https://api.bscscan.com',avax:'https://api.snowscan.xyz',ftm:'https://api.ftmscan.com',blast:'https://api.blastscan.io',linea:'https://api.lineascan.build',scroll:'https://api.scrollscan.com' };
    if (KEYS.etherscan && scanAPIs[cid]) {
      const scanBase = scanAPIs[cid] + '/api?apikey=' + KEYS.etherscan + '&address=' + addr;
      try {
        const [txR, tokR] = await Promise.allSettled([
          jget(scanBase + '&module=account&action=txlist&startblock=0&endblock=99999999&page=1&offset=10&sort=desc', 10000),
          jget(scanBase + '&module=account&action=tokentx&startblock=0&endblock=99999999&page=1&offset=10&sort=desc', 10000),
        ]);
        if (txR.status === 'fulfilled' && txR.value?.result && Array.isArray(txR.value.result)) {
          out.txs = txR.value.result.slice(0, 10).map(t => { const fi=checkAddressIntel(t.from),ti=checkAddressIntel(t.to); return { hash: t.hash, method: t.functionName?.split('(')[0] || 'transfer', from: t.from, from_label:fi?.label, to: t.to, to_label:ti?.label, value: (parseInt(t.value) / 1e18).toFixed(6), time: t.timeStamp ? new Date(t.timeStamp * 1000).toISOString() : null, status: t.isError === '0' ? 'ok' : 'error', fee: ((parseInt(t.gasUsed) * parseInt(t.gasPrice)) / 1e18).toFixed(8) }; });
        }
        if (tokR.status === 'fulfilled' && tokR.value?.result && Array.isArray(tokR.value.result)) {
          out.token_txs = tokR.value.result.slice(0, 10).map(function(t) {
            var fi = checkAddressIntel(t.from), ti = checkAddressIntel(t.to);
            var amt = t.tokenDecimal ? (parseInt(t.value) / Math.pow(10, parseInt(t.tokenDecimal))).toFixed(4) : t.value;
            return { hash: t.hash, token: t.tokenSymbol, token_name: t.tokenName, from: t.from, from_label: fi ? fi.label : null, to: t.to, to_label: ti ? ti.label : null, amount: amt, type: 'ERC-20', time: t.timeStamp ? new Date(t.timeStamp * 1000).toISOString() : null };
          });
        }
        out.src = 'rpc+etherscan';
      } catch {}
    }
    cSet(cacheKey, out, 2 * 60 * 1000);
    res.json(out);
  } catch(e){res.status(500).json({error:e.message});}
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 8. BTC TX
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/btc-tx/:hash', async (req, res) => {
  const hash = req.params.hash;
  if (!isValidBtcTx(hash)) return res.status(400).json({ error: 'Invalid BTC transaction hash' });
  try { const d = await jget('https://mempool.space/api/tx/' + hash); const inT = (d.vin||[]).reduce((s,v) => s + (v.prevout?.value||0), 0); const outT = (d.vout||[]).reduce((s,v) => s + (v.value||0), 0); res.json({ hash: d.txid, confirmed: !!d.status?.confirmed, block: d.status?.block_height, time: d.status?.block_time ? new Date(d.status.block_time*1000).toISOString() : 'unconfirmed', fee: d.fee, fee_rate: d.fee&&d.weight?(d.fee/(d.weight/4)).toFixed(1)+' sat/vB':null, size: d.size, weight: d.weight, version: d.version, inputs: (d.vin||[]).length, outputs: (d.vout||[]).length, in_btc: (inT/1e8).toFixed(8), out_btc: (outT/1e8).toFixed(8), link: 'https://mempool.space/tx/' + d.txid }); }
  catch(e) { res.status(500).json({ error: e.message }); }
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 9. EVM TX
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/evm-tx/:chain/:hash', async (req, res) => {
  const cid=req.params.chain.toLowerCase(),ch=CHAINS[cid]; if(!ch) return res.status(400).json({error:'Unknown chain'});
  if (!isValidTxHash(req.params.hash)) return res.status(400).json({ error: 'Invalid EVM transaction hash' });
  try{const tx=await evmRpc(cid,'eth_getTransactionByHash',[req.params.hash]);if(!tx)throw new Error('TX not found');const receipt=await evmRpc(cid,'eth_getTransactionReceipt',[req.params.hash]);const vw=safeBigInt(tx.value);let gu=0;try{if(receipt?.gasUsed)gu=parseInt(receipt.gasUsed,16);}catch{}let gp=0;try{if(tx.gasPrice)gp=parseInt(tx.gasPrice,16);}catch{}
    res.json({hash:tx.hash,chain:ch.name,block:tx.blockNumber?parseInt(tx.blockNumber,16):'pending',from:tx.from,to:tx.to,value:(Number(vw)/1e18).toFixed(6),symbol:ch.sym,gas_used:gu,gas_price_gwei:(gp/1e9).toFixed(2),fee:(gu*gp/1e18).toFixed(8),nonce:tx.nonce?parseInt(tx.nonce,16):0,status:receipt?(receipt.status==='0x1'?'SUCCESS':'FAILED'):'PENDING',link:ch.explorer+'/tx/'+tx.hash});}
  catch(e){res.status(500).json({error:e.message});}
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 10. WALLET RISK
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/risk/:addr', async (req, res) => {
  const addr = req.params.addr;
  const isBtc = isValidBtc(addr);
  const isEth = isValidEvm(addr);
  if (!isBtc && !isEth) return res.status(400).json({ error: 'Invalid BTC or ETH address' });
  try{let score=0,flags=[],bal='0',txCount=0;
    if(isBtc){const d=await jget('https://mempool.space/api/address/'+addr);const cs=d.chain_stats||{};const recv=cs.funded_txo_sum||0,spent=cs.spent_txo_sum||0,balance=recv-spent;txCount=cs.tx_count||0;bal=(balance/1e8).toFixed(8)+' BTC';if(balance===0&&recv>0){flags.push('FULLY_DRAINED');score+=20;}if(txCount>10000){flags.push('EXTREME_VOLUME');score+=25;}else if(txCount>1000){flags.push('HIGH_VOLUME');score+=15;}if((cs.funded_txo_count||0)-(cs.spent_txo_count||0)>100){flags.push('MANY_UTXOS');score+=10;}
      const intel=checkBtcIntel(addr);if(intel){flags.push(intel.category);if(intel.risk==='CRITICAL')score+=50;else if(intel.risk==='HIGH')score+=30;}}
    else{const[bH,nH,code]=await Promise.all([evmRpc('eth','eth_getBalance',[addr,'latest']),evmRpc('eth','eth_getTransactionCount',[addr,'latest']),evmRpc('eth','eth_getCode',[addr,'latest'])]);const bw=safeBigInt(bH);let n=0;try{if(nH)n=parseInt(nH,16);}catch{}if(isNaN(n))n=0;txCount=n;bal=(Number(bw)/1e18).toFixed(6)+' ETH';if(code&&code!=='0x'&&code.length>4){flags.push('CONTRACT');score+=5;}if(bw===0n&&n>0){flags.push('ZERO_BALANCE');score+=15;}if(n>10000){flags.push('EXTREME_ACTIVITY');score+=25;}else if(n>1000){flags.push('HIGH_ACTIVITY');score+=15;}
      const intel=checkAddressIntel(addr);if(intel){flags.push(intel.category);if(intel.risk==='CRITICAL')score+=50;else if(intel.risk==='HIGH')score+=30;}
      if(isOfacSanctioned(addr)){flags.push('OFAC_SANCTIONED');score+=50;}}
    score=Math.min(score,100);
    res.json({addr,chain:isBtc?'BTC':'ETH',score,level:score>=60?'HIGH_RISK':score>=30?'MEDIUM_RISK':'LOW_RISK',flags,bal,txs:txCount,lookup_urls:{chainabuse:'https://www.chainabuse.com/address/'+addr,cielo:'https://app.cielo.finance/profile/'+addr,arkham:'https://platform.arkhamintelligence.com/explorer/address/'+addr,metasleuth:isEth?'https://metasleuth.io/result/eth/'+addr:null,explorer:isBtc?'https://mempool.space/address/'+addr:'https://etherscan.io/address/'+addr,debank:isEth?'https://debank.com/profile/'+addr:null,oxt:isBtc?'https://oxt.me/address/'+addr:null}});
  } catch(e){res.status(500).json({error:e.message});}
});

// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
// 11. PWNED PASSWORD вЂ” k-anonymity HIBP
// в•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђв•ђ
app.get('/api/pwned', async (req, res) => {
  try{
    const hash=req.query.h;
    if(!hash || typeof hash !== 'string' || !/^[0-9a-fA-F]{40}$/.test(hash)) return res.status(400).json({error:'Provide ?h=SHA1_HASH. The plaintext password must be hashed in the browser.'});
    const sha1=hash.toUpperCase();
    const r=await sf('https://api.pwnedpasswords.com/range/'+sha1.substring(0,5));
    if (!r.ok) return res.json({ pwned: null, count: null, risk: 'UNKNOWN', source_available: false, error: 'HIBP unavailable' });
    const txt=await r.text();
    const m=txt.split('\r\n').find(l=>l.startsWith(sha1.substring(5)));
    const n=m?parseInt(m.split(':')[1]):0;
    res.json({pwned:n>0,count:n,risk:n===0?'SAFE':n<100?'LOW':n<10000?'MEDIUM':n<100000?'HIGH':'CRITICAL', source_available: true});
  }
  catch(e){res.json({pwned:null,count:null,risk:'UNKNOWN',source_available:false,error:e.message});}
});

app.get('/api/chains', (_, res) => res.json(Object.entries(CHAINS).map(([id, c]) => ({ id, name: c.name, symbol: c.sym }))));
app.get('/api/health', (_, res) => res.json({
  ok: true,
  v: '6.1',
  modules: 11,
  public_app: 'free',
  keys_loaded: Object.entries(KEYS).filter(([k,v])=>v).map(([k])=>k)
}));

const html = readFileSync(join(__dirname, 'index.html'), 'utf8');
app.get('/', (_, res) => { res.type('html').send(html); });
app.get('/index.html', (_, res) => { res.type('html').send(html); });

// Local dev
if (process.env.VERCEL !== '1') {
  app.listen(PORT, async () => {
    console.log('\n  TACHITRACK v6.1 - http://localhost:' + PORT);
    console.log('  Public web app: free to use');
    const loaded = Object.entries(KEYS).filter(([k, v]) => v).map(([k]) => k);
    if (loaded.length) console.log('  API keys loaded: ' + loaded.join(', '));
    else console.log('  No API keys set (works without, enhanced with keys вЂ” see .env.example)');
    console.log('');
  });
}

// Vercel serverless export
module.exports = app;
