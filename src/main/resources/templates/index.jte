<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport"
          content="width=device-width, user-scalable=no, initial-scale=1.0, maximum-scale=1.0, minimum-scale=1.0">
    <meta http-equiv="X-UA-Compatible" content="ie=edge">
    <script src="https://unpkg.com/htmx.org@latest"></script>
    <title>Store Example</title>
</head>
<body>
<form hx-post="/create-account" hx-on::afterRequest="handleResponse()">
    <label>
        Username
        <input type="text" name="username"/>
    </label>
    <label>
        Password
        <input type="password" name="password"/>
    </label>
    <button type="submit">Create</button>
</form>
<div id="msg"></div>
<script>
    function handleResponse(event) {
        document.getElementById('msg').innerHTML = `<form hx-post="/login">
            <label>
        Username
        <input type="text" name="username"/>
    </label>
    <label>
        Password
        <input type="password" name="password"/>
    </label>
    <button type="submit">Login</button>
</form>`
    }
</script>
</body>
</html>