import hashlib

def crack_sha1_hash(hash, use_salts=False):
    # 1. Load the passwords from the database file
    passwords_arr = []
    with open('top-10000-passwords.txt', 'r') as f:
        passwords_arr = [line.strip() for line in f]
    
    # 2. Load the salts if the optional argument is True
    salts_arr = []
    if use_salts:
        with open('known-salts.txt', 'r') as f:
            salts_arr = [line.strip() for line in f]
            
    # 3. Check each password
    for p in passwords_arr:
        if use_salts:
            for s in salts_arr:
                # Check Prepend Salt: salt + password
                prepend_attempt = hashlib.sha1((s + p).encode('utf-8')).hexdigest()
                if prepend_attempt == hash:
                    return p
                
                # Check Append Salt: password + salt
                append_attempt = hashlib.sha1((p + s).encode('utf-8')).hexdigest()
                if append_attempt == hash:
                    return p
        else:
            # Check just the password (no salt)
            attempt = hashlib.sha1(p.encode('utf-8')).hexdigest()
            if attempt == hash:
                return p
                
    # 4. Return this message if no match is found
    return "PASSWORD NOT IN DATABASE"