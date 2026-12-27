local function decrypt(cipher,key,nonce,tag,customAad)
if #key~=32 or #nonce~=12 or #tag~=16 then error("Invalid envelope",0) end
local bxor,band,rol=bit32.bxor,bit32.band,bit32.lrotate
local function word(s,i)
local a,b,c,d=string.byte(s,i,i+3)
return a+b*256+c*65536+d*16777216
end
local function block(counter)
local x={1634760805,857760878,2036477234,1797285236}
for i=1,8 do x[i+4]=word(key,(i-1)*4+1) end
x[13]=counter
for i=1,3 do x[i+13]=word(nonce,(i-1)*4+1) end
local w=table.clone(x)
local function q(a,b,c,d)
w[a]=(w[a]+w[b])%4294967296;w[d]=rol(bxor(w[d],w[a]),16)
w[c]=(w[c]+w[d])%4294967296;w[b]=rol(bxor(w[b],w[c]),12)
w[a]=(w[a]+w[b])%4294967296;w[d]=rol(bxor(w[d],w[a]),8)
w[c]=(w[c]+w[d])%4294967296;w[b]=rol(bxor(w[b],w[c]),7)
end
for _=1,10 do
q(1,5,9,13);q(2,6,10,14);q(3,7,11,15);q(4,8,12,16)
q(1,6,11,16);q(2,7,12,13);q(3,8,9,14);q(4,5,10,15)
end
local out=buffer.create(64)
for i=1,16 do buffer.writeu32(out,(i-1)*4,(w[i]+x[i])%4294967296) end
return buffer.tostring(out)
end
local function limbs(bytes)
local result=table.create(10,0)
for i=1,#bytes do
local bit=(i-1)*8;local index=math.floor(bit/13)+1;local shift=bit%13
local value=string.byte(bytes,i)*2^shift
result[index]+=value%8192
if index<10 then result[index+1]+=math.floor(value/8192) end
end
return result
end
local first=block(0)
local rb=table.create(16)
for i=1,16 do rb[i]=string.byte(first,i) end
for _,i in {4,8,12,16} do rb[i]=band(rb[i],15) end
for _,i in {5,9,13} do rb[i]=band(rb[i],252) end
local r=limbs(string.char(table.unpack(rb)))
local h=table.create(10,0)
local aad=customAad or "LUAU-VM:3"
local function pad(s) return s..string.rep("\0",(16-#s%16)%16) end
local lengths=buffer.create(16)
buffer.writeu32(lengths,0,#aad);buffer.writeu32(lengths,8,#cipher)
local message=pad(aad)..pad(cipher)..buffer.tostring(lengths)
for offset=1,#message,16 do
local n=limbs(string.sub(message,offset,offset+15).."\1")
for i=1,10 do h[i]+=n[i] end
local product=table.create(10,0)
for i=1,10 do for j=1,10 do
local index=i+j-1;local v=h[i]*r[j]
if index>10 then index-=10;v*=5 end
product[index]+=v
end end
h=product
for _=1,4 do
for i=1,9 do local carry=math.floor(h[i]/8192);h[i]%=8192;h[i+1]+=carry end
local carry=math.floor(h[10]/8192);h[10]%=8192;h[1]+=carry*5
end
end
local greater=true
for i=10,2,-1 do if h[i]~=8191 then greater=false;break end end
if greater and h[1]>=8187 then
h[1]-=8187
for i=2,10 do h[i]-=8191 end
end
local expected=table.create(16)
local carry=0
for i=1,16 do
local bit=(i-1)*8;local index=math.floor(bit/13)+1;local shift=bit%13
local value=math.floor(h[index]/2^shift)
if shift>5 and index<10 then value+=h[index+1]*2^(13-shift) end
local sum=value%256+string.byte(first,i+16)+carry
expected[i]=sum%256;carry=math.floor(sum/256)
end
local difference=0
for i=1,16 do difference=bit32.bor(difference,bxor(expected[i],string.byte(tag,i))) end
if difference~=0 then error("Authentication failed",0) end
local output=buffer.create(#cipher)
for offset=1,#cipher,64 do
local stream=block(math.floor((offset-1)/64)+1)
for i=0,math.min(63,#cipher-offset) do
buffer.writeu8(output,offset+i-1,bxor(string.byte(cipher,offset+i),string.byte(stream,i+1)))
end
end
return buffer.tostring(output)
end
return decrypt
