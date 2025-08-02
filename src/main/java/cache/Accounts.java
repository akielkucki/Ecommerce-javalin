package cache;

import models.Account;

import java.util.Collection;
import java.util.HashMap;

public class Accounts {
    private final HashMap<String, Account> accounts;
    public Accounts() {
        accounts = new HashMap<>();
    }
    public void addAccount(Account account) {
        accounts.putIfAbsent(account.getId(), account);
    }
    public Account getAccount(String id) {
        return accounts.get(id);
    }
    public Collection<Account> getAccounts() {
        return accounts.values();
    }
    public Account findByUsername(String username) {
        return accounts.values().stream().filter(a -> a.getUsername().equals(username)).findFirst().orElse(null);
    }
}
