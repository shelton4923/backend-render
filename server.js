// server.js
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const bcrypt = require("bcrypt");
const { JsonRpcProvider, Contract, Interface, formatEther, formatUnits } = require("ethers");

const app = express();
app.use(cors());
app.use(express.json());

// --- CONFIGURATION & SETUP ---
const MONGO_URI = "mongodb+srv://sheltondsouza4923:jCT08XXHIYQ5OZQt@cluster0.phklsbp.mongodb.net/Web3";
const PORT = 5000;
const provider = new JsonRpcProvider("https://data-seed-prebsc-1-s1.binance.org:8545");

// FIXED: Using a valid BSC Testnet USDC address
const USDT_CONTRACT_ADDRESS = "0x337610d27c682E347C9cD60BD4b3b107C9d34dDd";
const USDC_CONTRACT_ADDRESS = "0x64544552F334551443452B52e785532E3479495E"; 
const ERC20_ABI = ["event Transfer(address indexed from, address indexed to, uint256 value)", "function decimals() view returns (uint8)", "function symbol() view returns (string)"];
const erc20Interface = new Interface(ERC20_ABI);

mongoose.connect(MONGO_URI, { useNewUrlParser: true, useUnifiedTopology: true })
    .then(() => console.log('✅ MongoDB connected successfully.'))
    .catch(err => console.error('❌ MongoDB connection error:', err));

// --- DATABASE SCHEMAS ---
const walletSchema = new mongoose.Schema({
  name: { type: String, unique: true, required: true, lowercase: true },
  address: { type: String, required: true },
  privateKey: { type: String, required: true }, // Note: In a real-world app, this should be encrypted at rest
  mnemonic: { type: String, required: true },   // Note: In a real-world app, this should be encrypted at rest
  passwordHash: { type: String, required: true },
});

const txSchema = new mongoose.Schema({
  hash: { type: String, unique: true, required: true },
  from: { type: String, lowercase: true, index: true },
  to: { type: String, lowercase: true, index: true },
  amount: String,
  tokenName: String,
  blockNumber: Number,
  timestamp: Date,
});

const contactSchema = new mongoose.Schema({
  walletAddress: { type: String, required: true, index: true },
  contactName: { type: String, required: true },
  contactAddress: { type: String, required: true, lowercase: true },
});

// Ensure a user cannot add the same contact address twice
contactSchema.index({ walletAddress: 1, contactAddress: 1 }, { unique: true });


const Wallet = mongoose.model("Wallet", walletSchema);
const TxLog = mongoose.model("TxLog", txSchema);
const Contact = mongoose.model("Contact", contactSchema);

// --- API ENDPOINTS ---
app.post("/api/wallet", async (req, res) => {
    try {
        const { name, address, privateKey, mnemonic, password } = req.body;
        if (!name?.trim() || !password?.trim()) {
            return res.status(400).json({ error: "Name and password are required" });
        }
        const passwordHash = await bcrypt.hash(password, 12);
        await new Wallet({ name, address, privateKey, mnemonic, passwordHash }).save();
        res.status(201).json({ message: "Wallet saved successfully!" });
    } catch (err) {
        if (err.code === 11000) {
            return res.status(409).json({ error: "A wallet with this name already exists." });
        }
        console.error(err);
        res.status(500).json({ error: "Server error during wallet creation" });
    }
});

app.post("/api/wallet/:name", async (req, res) => {
    try {
        const { name } = req.params;
        const { password } = req.body;
        if (!password) {
            return res.status(400).json({ error: "Password is required." });
        }
        const wallet = await Wallet.findOne({ name: name.toLowerCase() });
        if (!wallet) return res.status(404).json({ error: "Wallet not found" });

        const isPasswordCorrect = await bcrypt.compare(password, wallet.passwordHash);
        if (!isPasswordCorrect) return res.status(401).json({ error: "Invalid password" });
        
        // SECURITY FIX: DO NOT send passwordHash or password back to the client.
        const { passwordHash, ...walletData } = wallet.toObject();
        res.json(walletData); // The frontend doesn't need the password after login
    } catch (err) {
        res.status(500).json({ error: "Server error while accessing wallet" });
    }
});

app.put("/api/wallet/reset-password", async (req, res) => {
    try {
        const { name, mnemonic, newPassword } = req.body;
        const wallet = await Wallet.findOne({ name: name.toLowerCase() });
        if (!wallet) return res.status(404).json({ error: "Wallet not found." });
        if (wallet.mnemonic.trim() !== mnemonic.trim()) return res.status(401).json({ error: "The provided Mnemonic Phrase is incorrect." });

        const newPasswordHash = await bcrypt.hash(newPassword, 12);
        wallet.passwordHash = newPasswordHash;
        await wallet.save();
        res.status(200).json({ message: "Password reset successfully. You can now log in." });
    } catch (err) {
        res.status(500).json({ error: "An internal server error occurred." });
    }
});

// NEW ENDPOINT: Securely verify password to show secrets
app.post('/api/wallet/verify-password', async (req, res) => {
    try {
        const { name, password } = req.body;
        if (!name || !password) {
            return res.status(400).json({ error: "Wallet name and password are required." });
        }
        const wallet = await Wallet.findOne({ name: name.toLowerCase() });
        if (!wallet) return res.status(404).json({ error: "Wallet not found." });

        const isPasswordCorrect = await bcrypt.compare(password, wallet.passwordHash);
        if (!isPasswordCorrect) return res.status(401).json({ error: "Incorrect password." });
        
        // If password is correct, return the secrets for temporary display
        res.json({ privateKey: wallet.privateKey, mnemonic: wallet.mnemonic });
    } catch (error) {
        res.status(500).json({ error: 'Server error during password verification.' });
    }
});


app.post("/api/tx/:hash", async (req, res) => {
    try {
        const { hash } = req.params;
        if (await TxLog.findOne({ hash })) return res.status(200).json({ message: "Transaction already logged." });

        const receipt = await provider.getTransactionReceipt(hash);
        if (!receipt) return res.status(404).json({ error: "Transaction not found or not yet mined." });

        const block = await provider.getBlock(receipt.blockNumber);
        const tx = await provider.getTransaction(hash);
        let amount, tokenName, actualTo = receipt.to, tokenSymbol;

        if (tx.data === "0x") {
            amount = formatEther(tx.value);
            tokenName = "BNB";
        } else {
            const transferEventTopic = erc20Interface.getEvent("Transfer").topicHash;
            const tokenLog = receipt.logs.find(log => log.topics[0] === transferEventTopic && log.topics.length === 3);
            
            if (tokenLog) {
                const parsedLog = erc20Interface.parseLog(tokenLog);
                actualTo = parsedLog.args.to;
                const tokenContract = new Contract(tokenLog.address, ERC20_ABI, provider);
                const [decimals, symbol] = await Promise.all([
                    tokenContract.decimals(),
                    tokenContract.symbol()
                ]);
                amount = formatUnits(parsedLog.args.value, decimals);
                tokenName = symbol;
            } else {
                tokenName = "Contract Interaction";
                amount = "0";
            }
        }
        const logData = { hash, from: receipt.from, to: actualTo || receipt.to, blockNumber: receipt.blockNumber, amount, tokenName, timestamp: new Date(block.timestamp * 1000) };
        await new TxLog(logData).save();
        res.status(201).json(logData);
    } catch (err) {
        console.error("TX Log Error:", err);
        res.status(500).json({ error: "Server error while logging transaction" });
    }
});

app.get("/api/history/:address", async (req, res) => {
    try {
        const { address } = req.params;
        const history = await TxLog.find({ $or: [{ from: address.toLowerCase() }, { to: address.toLowerCase() }] }).sort({ timestamp: -1 });
        res.json(history);
    } catch (err) {
        res.status(500).json({ error: "Failed to fetch transaction history" });
    }
});

app.get("/api/contacts/:walletAddress", async (req, res) => {
  try {
    const contacts = await Contact.find({ walletAddress: req.params.walletAddress });
    res.json(contacts);
  } catch (err) {
    res.status(500).json({ error: "Failed to fetch contacts." });
  }
});

app.post("/api/contacts", async (req, res) => {
  try {
    const { walletAddress, contactName, contactAddress } = req.body;
    await new Contact({ walletAddress, contactName, contactAddress: contactAddress.toLowerCase() }).save();
    res.status(201).json({ message: "Contact added!" });
  } catch (err) {
    // IMPROVEMENT: Handle duplicate contact error
    if (err.code === 11000) {
        return res.status(409).json({ error: "This contact address already exists." });
    }
    res.status(500).json({ error: "Failed to save contact." });
  }
});

app.delete("/api/contacts/:contactId", async (req, res) => {
  try {
    const result = await Contact.findByIdAndDelete(req.params.contactId);
    if (!result) {
        return res.status(404).json({ error: "Contact not found." });
    }
    res.status(200).json({ message: "Contact deleted." });
  } catch (err) {
    res.status(500).json({ error: "Failed to delete contact." });
  }
});

app.listen(PORT, () => console.log(`🚀 Server running on http://localhost:${PORT}`));