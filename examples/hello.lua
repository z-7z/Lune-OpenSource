local greeting = "hello from Lune-Bot"
local function add(a, b)
	return a + b
end

local total = 0
for i = 1, 5 do
	total = total + add(i, 10)
end

print(greeting, total)
