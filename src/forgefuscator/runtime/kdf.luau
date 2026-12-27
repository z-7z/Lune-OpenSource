local k={1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298}
local band,bxor,rshift,rol=bit32.band,bit32.bxor,bit32.rshift,bit32.lrotate
local function u32(s,i)local a,b,c,d=string.byte(s,i,i+3)return a*16777216+b*65536+c*256+d end
local function out32(n)return string.char(band(rshift(n,24),255),band(rshift(n,16),255),band(rshift(n,8),255),band(n,255))end
local function digest(s)
local n=#s;local q=n*8;s=s..string.char(128)..string.rep("\0",(55-n%64)%64)local z={}for i=8,1,-1 do z[i]=q%256;q=math.floor(q/256)end;s=s..string.char(table.unpack(z))
local h={1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225}
for p=1,#s,64 do
local w=table.create(64,0)for i=1,16 do w[i]=u32(s,p+(i-1)*4)end
for i=17,64 do local x=w[i-15];local y=w[i-2];w[i]=(w[i-16]+bxor(rol(x,25),rol(x,14),rshift(x,3))+w[i-7]+bxor(rol(y,15),rol(y,13),rshift(y,10)))%4294967296 end
local a,b,c,d,e,f,g,hh=h[1],h[2],h[3],h[4],h[5],h[6],h[7],h[8]
for i=1,64 do local s1=bxor(rol(e,26),rol(e,21),rol(e,7));local ch=bxor(band(e,f),band(bit32.bnot(e),g));local t1=(hh+s1+ch+k[i]+w[i])%4294967296;local s0=bxor(rol(a,30),rol(a,19),rol(a,10));local maj=bxor(band(a,b),band(a,c),band(b,c));local t2=(s0+maj)%4294967296;hh=g;g=f;f=e;e=(d+t1)%4294967296;d=c;c=b;b=a;a=(t1+t2)%4294967296 end
h[1]=(h[1]+a)%4294967296;h[2]=(h[2]+b)%4294967296;h[3]=(h[3]+c)%4294967296;h[4]=(h[4]+d)%4294967296;h[5]=(h[5]+e)%4294967296;h[6]=(h[6]+f)%4294967296;h[7]=(h[7]+g)%4294967296;h[8]=(h[8]+hh)%4294967296
end
local out=""for i=1,8 do out..=out32(h[i])end return out
end
local function hmac(key,message)
if #key>64 then key=digest(key)end
key=key..string.rep("\0",64-#key)local i=""local o=""for n=1,64 do local v=string.byte(key,n)i..=string.char(bxor(v,54))o..=string.char(bxor(v,92))end
return digest(o..digest(i..message))
end
local function hkdf(ikm,salt,info)
local prk=hmac(salt or string.rep("\0",32),ikm)return hmac(prk,(info or "")..string.char(1))
end
return hkdf
